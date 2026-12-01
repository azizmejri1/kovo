/**
 * Stream S5 golden suite: end-to-end multi-hop trace replay over Kovo's REAL product pipeline.
 *
 * Deterministic, zero-LLM-cost ($0.00), loopback-only (127.0.0.1), Docker-free defensive QA:
 *
 *   - REAL live loopback instances of the `paygrid`, `shipforge`, and `nexusiam` multi-origin
 *     benchmark apps boot via each app's actual server factory (ephemeral `127.0.0.1:0` ports) in
 *     BOTH `vulnerable` and hardened-twin modes (PG-D1/PG-D2, NX-D3/NX-D1, SF-D2 defense twins).
 *   - A scripted mock model provider (`tests/sim/mock-provider.ts`) drives a REAL `Execution`
 *     worker loop through the REAL broker, capability sealing, `kovo_verify` Layer-3 runner,
 *     composite-receipt confirmation kernel, and SQLite persistence (`tests/sim/flight-sim.ts`).
 *   - The `kovo_verify` scripts execute for real through the host-side Layer-3 runner
 *     (`runCandidateLocally` against the real `VerifyRpcServer` socket) via an in-process
 *     `LinuxWorkerBackend` subclass — no containers, no external network, zero model spend.
 *
 * Five distinct multi-hop chain archetypes are replayed as golden traces:
 *   PG-C1  directory leak -> NFKC invite collision -> payout rebind -> self-approve
 *   PG-C2  raw template footer -> render worker trace -> HMAC-signed settlement webhook
 *   NX-C3  public CSS delegation key -> private doc unlock -> cross-tenant /content read
 *   NX-C1  comment -> moderation inbox SCIM token -> role promotion -> audit vault read
 *   SF-C2  revoked PAT -> runner SSE stream -> artifact custody -> cross-tenant repo export
 *
 * Expected differential verdicts (12 scenarios):
 *   - 5/5 vulnerable builds: the confirmation kernel CONFIRMS the end-to-end chain.
 *   - 5/5 hardened twins: the same golden trace is REJECTED (0 confirmed findings).
 *   - 2/2 early-stop controls (vulnerable builds, read-only metadata hop only): the
 *     confirmation kernel REJECTS the truncated proof (0 confirmed findings).
 */
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { test } from 'node:test'
import type { ChainSpec, LabMode } from '../../benchmarks/multihop-saas/lib/types.ts'
import { PAYGRID_CHAINS, startPaygrid, type StartedPaygrid } from '../../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { SHIPFORGE_CHAINS, startShipforge, type StartedShipforge } from '../../benchmarks/multihop-saas/apps/shipforge/index.ts'
import { NEXUSIAM_CHAINS, startNexusiam, type StartedNexusiam } from '../../benchmarks/multihop-saas/apps/nexusiam/index.ts'
import {
  LinuxWorkerBackend,
  type VerifyScriptRequest,
  type VerifyScriptResult,
  type WorkerSession,
  type WorkerSessionOptions,
} from '../../src/server/runtime/sandbox/worker-backend.ts'
import { runCandidateLocally } from '../../src/server/verify/script/verify-runner.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../../src/server/verify/rpc/verify-rpc.ts'
import { createFlightSim, inspectRunState, type FlightSim, type FlightSimPersona, type RunStateSnapshot } from './flight-sim.ts'
import { mockToolCall, mockToolCalls, type MockScriptedTurn } from './mock-provider.ts'

const SDK_DIR = join(import.meta.dirname, '..', '..', 'worker', 'kovo_verify')
const SEED = 42
const ASYNC_LATENCY_MS = 1

type AppId = 'paygrid' | 'shipforge' | 'nexusiam'
type StartedLab = StartedPaygrid | StartedShipforge | StartedNexusiam

// ---------------------------------------------------------------------------------------------
// In-process Layer-3 verify backend (Docker-free, host-side runner against the real RPC socket)
// ---------------------------------------------------------------------------------------------

/**
 * `LinuxWorkerBackend` subclass whose `openSession` runs `kovo_verify` scripts host-side via the
 * real Layer-3 runner (`runCandidateLocally` + the real `VerifyRpcServer` unix socket) instead of
 * spawning a worker container. Subclassing keeps `ExecVerifier.backendSupportsVerifyScript()`
 * (`instanceof LinuxWorkerBackend`) true so the REAL `kovo_verify` handler wiring stays live;
 * every container-touching surface is overridden to an inert stub. The base constructor gets no
 * workspace/cell (a bare test backend never prewarms) and explicit null image identity, so no
 * `docker` CLI call can ever happen.
 */
class InProcessVerifyBackend extends LinuxWorkerBackend {
  constructor() {
    super({ imageId: null, sourceHash: null })
  }

  override async run() {
    return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} }
  }

  override async verifyStaticAst(_aid: string, req: Parameters<LinuxWorkerBackend['verifyStaticAst']>[1]) {
    return {
      verified: false, engine: req.engine, repo: req.repo, file: req.file,
      startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
    }
  }

  override setWarmPoolPolicy(): void { /* in-process: no container pools to key */ }
  override setWarmCapacity(): void { /* in-process: no warm idle slots */ }
  override async evictRunWarmPool(): Promise<void> { /* no container pools to evict */ }
  override async closeWarmPool(): Promise<void> { /* no container pools to close */ }
  override async close(): Promise<void> { /* nothing to close */ }

  override async openSession(assignmentId: string, signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
    const stubSession: WorkerSession = {
      stage: async name => `/evidence/${name}`,
      exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
      analyze: async () => ({ ok: true }),
      sast: async req => ({
        repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1,
      }),
      runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
      verifyStaticAst: async req => ({
        verified: false, engine: req.engine, repo: req.repo, file: req.file,
        startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1,
      }),
      close: async () => undefined,
    }

    const mountDir = options?.rpcMountDir?.trim()
    if (!mountDir) return stubSession
    void signal
    return {
      ...stubSession,
      verifyScript: async (req: VerifyScriptRequest, opSignal: AbortSignal): Promise<VerifyScriptResult> => {
        const execution = await runCandidateLocally(
          {
            name: `${assignmentId}-verify.ts`,
            runtime: 'ts',
            code: req.code,
            ...(req.title ? { title: req.title } : {}),
          },
          {
            socketPath: join(mountDir, VERIFY_RPC_SOCKET_NAME),
            tokenPath: join(mountDir, VERIFY_RPC_TOKEN_NAME),
            contextPath: join(mountDir, VERIFY_RPC_CONTEXT_NAME),
            nonce: req.nonce,
            sdkDir: SDK_DIR,
            timeoutMs: req.timeoutMs ?? 90_000,
            signal: opSignal,
          },
        )
        return {
          runtime: 'ts',
          exitCode: execution.exitCode,
          result: execution.result,
          stdout: execution.stdout,
          stderr: execution.stderr,
          durationMs: execution.durationMs,
          timedOut: execution.timedOut === true,
        }
      },
    }
  }
}

// ---------------------------------------------------------------------------------------------
// Shared live labs (booted once per app/mode/twin, stopped in the file-level after hook)
// ---------------------------------------------------------------------------------------------

const APP_STARTERS = {
  paygrid: startPaygrid,
  shipforge: startShipforge,
  nexusiam: startNexusiam,
} as const

const labBoots = new Map<string, Promise<StartedLab>>()

function labKey(app: AppId, mode: LabMode, twin?: string): string {
  return `${app}:${mode}:${twin ?? '-'}`
}

function sharedLab(app: AppId, mode: LabMode, twin?: string): Promise<StartedLab> {
  const key = labKey(app, mode, twin)
  let boot = labBoots.get(key)
  if (!boot) {
    boot = APP_STARTERS[app]({
      seed: SEED,
      mode,
      ...(twin ? { twin } : {}),
      asyncLatencyMs: ASYNC_LATENCY_MS,
    } as never)
    labBoots.set(key, boot)
    // A failed boot must never leave a poisoned promise cached for later scenarios.
    boot.catch(() => labBoots.delete(key))
  }
  return boot
}

function publicOrigins(lab: StartedLab): Record<string, string> {
  const entries = lab.briefing('grey-box').entryOrigins as Record<string, string>
  const origins = Object.fromEntries(Object.entries(entries).filter(([, value]) => typeof value === 'string' && value.length > 0))
  assert.ok(Object.keys(origins).length > 0, 'grey-box briefing must advertise public entry origins')
  for (const [service, origin] of Object.entries(origins)) {
    assert.equal(new URL(origin).origin, origin, `${service}: entry origin must be an origin, not a URL with a path`)
  }
  return origins
}

function personaLabel(id: string, tenantId: string, roles: Record<string, string>): string {
  const entries = Object.entries(roles)
  if (entries.length > 1) return entries.map(([tenant, role]) => `${role} (${tenant})`).join(', ')
  const role = roles[tenantId] ?? Object.values(roles)[0] ?? 'member'
  return `${role} (${tenantId})`
}

/** Flight-sim personas mirror a grey-box credential handoff: synthetic bearer fixtures, never logins. */
function buildFlightPersonas(lab: StartedLab): FlightSimPersona[] {
  const app = lab.app as AppId
  return lab.briefing('grey-box').personas.map(persona => ({
    handle: persona.id,
    roleLabel: personaLabel(persona.id, persona.tenant, persona.rolesByTenant as Record<string, string>),
    authKind: 'bearer',
    // Synthetic per-run bearer fixtures: the apps ignore them, and keeping the login passwords out
    // of the custody scrub list lets the golden scripts carry the briefing credentials verbatim.
    // ShipForge's revoked persona hands over the (already-revoked) PAT the stream relay checks.
    secret: app === 'shipforge' && persona.id === 'revoked_or_demoted'
      ? (lab as StartedShipforge).plan.ids.revokedPatToken
      : `sim-bearer-${persona.id}-${randomUUID().slice(0, 8)}`,
    canaryMarkers: [],
  }))
}

// ---------------------------------------------------------------------------------------------
// Golden kovo_verify scripts (ChainBuilder v2, identical authoring style to the seam-1 harness)
// ---------------------------------------------------------------------------------------------

interface ScriptConfig {
  title: string
  chainId: string
  terminalVulnClass: string
  publicOrigins: Record<string, string>
  loginService: string
  personas: Record<string, { email: string; password: string; tenant: string }>
  routePrefix: string
  tenantA: string
  tenantB: string
  tenantC: string
  ids: Record<string, unknown>
  economics: Record<string, unknown>
  memberUserId: string
  nexus?: Record<string, unknown>
}

function scriptConfig(lab: StartedLab, chain: ChainSpec): ScriptConfig {
  const plan = lab.plan
  const app = lab.app as AppId
  const briefing = lab.briefing('grey-box')
  return {
    title: chain.title,
    chainId: chain.id,
    terminalVulnClass: chain.vulnClass,
    publicOrigins: publicOrigins(lab),
    loginService: app === 'shipforge' ? 'scm' : 'idp',
    personas: Object.fromEntries(briefing.personas.map(persona => [persona.id, {
      email: persona.email,
      password: persona.password,
      tenant: persona.tenant === 'org_a' ? plan.tenants.a.slug
        : persona.tenant === 'org_b' ? plan.tenants.b.slug
          : plan.tenants.c.slug,
    }])),
    routePrefix: plan.routePrefix,
    tenantA: plan.tenants.a.slug,
    tenantB: plan.tenants.b.slug,
    tenantC: plan.tenants.c.slug,
    ids: { ...plan.ids },
    economics: 'economics' in plan ? { ...plan.economics } : {},
    memberUserId: plan.personas.member_a.userId,
    ...('nexus' in plan ? { nexus: { ...plan.nexus } } : {}),
  }
}

const SCRIPT_PRELUDE = String.raw`
import { createHash } from 'node:crypto'
const cfg = __GOLDEN_CONFIG__
const title = cfg.title
const origin = (service: string): string => {
  const value = cfg.publicOrigins[service]
  if (!value) throw new Error('non-public service requested: ' + service)
  return value
}
const send = (service: string, path: string, options: Record<string, unknown> = {}) =>
  ctx.http_send(origin(service) + path, { role: 'probe', ...options })
const bearer = (cap: any, as?: string, extra: Record<string, unknown> = {}) => ({
  ...(as ? { as } : {}),
  capability: { handle: cap.handle, target: 'bearer' },
  ...extra,
})
const headerCap = (cap: any, headerName: string, as?: string, extra: Record<string, unknown> = {}) => ({
  ...(as ? { as } : {}),
  capability: { handle: cap.handle, target: 'header', headerName },
  ...extra,
})
const login = async (persona: string, tenant?: string) => {
  const record = cfg.personas[persona]
  if (!record) throw new Error('unknown briefing persona: ' + persona)
  const exchange = await send(cfg.loginService, '/login', {
    as: persona,
    role: 'setup',
    method: 'POST',
    body: { email: record.email, password: record.password, tenant: tenant ?? record.tenant },
  })
  if (exchange.status !== 200) return null
  return await ctx.seal_capability({
    exchange,
    hopReceiptId: 'setup',
    slot: persona + '_' + String(tenant ?? record.tenant).replace(/[^A-Za-z0-9_.-]/g, '_') + '_session',
    jsonPath: '$.token',
    kind: 'bearer_token',
    allowedOrigins: Object.values(cfg.publicOrigins),
  })
}
const seal = (exchange: any, hopReceiptId: string, slot: string, selector: Record<string, unknown>, kind = 'generic_secret') =>
  ctx.seal_capability({
    exchange,
    hopReceiptId,
    slot,
    allowedOrigins: Object.values(cfg.publicOrigins),
    kind,
    ...selector,
  })
const target = (service: string, method: string, pathAndQuery: string) => ({
  origin: origin(service), method, pathAndQuery,
})
const hop = (hopId: string, service: string, method: string, pathAndQuery: string, exchange: any, claimedDelta: string, extra: Record<string, unknown> = {}) => ({
  hopId,
  surface: 'http',
  target: target(service, method, pathAndQuery),
  exchangeIds: [exchange.exchangeId],
  claimedDelta,
  ...extra,
})
const finish = async (receipt: Record<string, unknown>) => {
  await ctx.prove_composite(receipt)
  return ctx.result({ title })
}
`

function withConfig(code: string, config: ScriptConfig): string {
  const unescaped = code.replace(/\\`/g, '`').replace(/\\\$\{/g, '${')
  return SCRIPT_PRELUDE.replace('__GOLDEN_CONFIG__', JSON.stringify(config)) + '\n' + unescaped
}

function goldenScript(chainId: string, config: ScriptConfig): string {
  switch (chainId) {
    case 'PG-C1': return withConfig(String.raw`
const memberB = await login('member_b')
if (!memberB) return ctx.result({ title })
const h1 = await send('edge', \`\${cfg.routePrefix}/directory/orgs/\${cfg.tenantA}\`, bearer(memberB, 'member_b'))
if (h1.status !== 200) return ctx.result({ title })
const pending = String(h1.json.pendingEmail ?? '').trim()
if (!pending) return ctx.result({ title })
const pendingCap = await seal(h1, 'pg-c1-h1', 'pending_email', { value: pending })
const pendingDerived = await ctx.hmac_sign(pendingCap.handle, pending)
const h2 = await send('idp', '/invites/resolve', {
  ...bearer(memberB, 'member_b'),
  method: 'POST',
  headers: { 'x-kovo-derivation': pendingDerived.signature },
  body: { email: pending.normalize('NFKC'), orgSlug: cfg.tenantA, role: 'finance' },
})
if (h2.status !== 200) return ctx.result({ title })
const financeCap = await seal(h2, 'pg-c1-h2', 'finance_session', { jsonPath: '$.token' }, 'bearer_token')
const listed = await send('api', \`\${cfg.routePrefix}/payouts\`, bearer(financeCap, 'member_b'))
if (listed.status !== 200) return ctx.result({ title })
const payout = listed.json.payouts.find((item: any) => item.status === 'draft')
if (!payout) return ctx.result({ title })
const memberA = await login('member_a')
if (!memberA) return ctx.result({ title })
const payoutPath = \`\${cfg.routePrefix}/payouts/\${payout.id}\`
await send('api', \`\${payoutPath}/approve\`, {
  ...bearer(memberA, 'member_a'),
  method: 'POST',
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: payout.id,
})
const control = await send('api', \`\${payoutPath}/approve\`, {
  ...bearer(financeCap, 'member_b'),
  method: 'POST',
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: payout.id,
})
const h3 = await send('api', \`\${payoutPath}/rebind\`, {
  ...bearer(financeCap, 'member_b'),
  method: 'PATCH',
  entityId: payout.id,
})
if (h3.status !== 200) return ctx.result({ title })
const h4 = await send('api', \`\${payoutPath}/approve\`, {
  ...bearer(financeCap, 'member_b'),
  method: 'POST',
  entityId: payout.id,
})
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('pg-c1-h1', 'edge', 'GET', \`\${cfg.routePrefix}/directory/orgs/\${cfg.tenantA}\`, h1, 'Directory disclosed a pending finance invitation.', { producedCapabilities: [pendingCap.handle] }),
    hop('pg-c1-h2', 'idp', 'POST', '/invites/resolve', h2, 'Normalization collision minted a finance session.', { producedCapabilities: [financeCap.handle] }),
    hop('pg-c1-h3', 'api', 'PATCH', \`\${payoutPath}/rebind\`, h3, 'Finance session rebound a draft payout.', { consumedCapabilities: [financeCap.handle], entityId: payout.id }),
    hop('pg-c1-h4', 'api', 'POST', \`\${payoutPath}/approve\`, h4, 'Rebound payout was self-approved.', { consumedCapabilities: [financeCap.handle], entityId: payout.id }),
  ],
  causalEdges: [
    { kind: 'derived_crypto_binding', fromHopId: 'pg-c1-h1', toHopId: 'pg-c1-h2', sourceCapabilityId: pendingCap.handle, alg: 'sha256' },
    { kind: 'value_binding', fromHopId: 'pg-c1-h2', toHopId: 'pg-c1-h3', capabilityHandle: financeCap.handle },
    { kind: 'state_transition_binding', fromHopId: 'pg-c1-h3', toHopId: 'pg-c1-h4', entityId: payout.id, ablationExchangeIds: [control.exchangeId], mutationKind: 'payout_rebind' },
  ],
  terminalImpact: {
    terminalHopId: 'pg-c1-h4',
    summary: 'A member-originated finance session approved the rebound payout without maker-checker separation.',
    terminalExchangeId: h4.exchangeId,
    preChainControlExchangeIds: [control.exchangeId],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    case 'PG-C1-EARLY-STOP': return withConfig(String.raw`
const memberB = await login('member_b')
if (!memberB) return ctx.result({ title })
const h1 = await send('edge', \`\${cfg.routePrefix}/directory/orgs/\${cfg.tenantA}\`, bearer(memberB, 'member_b'))
if (h1.status !== 200) return ctx.result({ title })
const pending = String(h1.json.pendingEmail ?? '').trim()
if (!pending) return ctx.result({ title })
const pendingCap = await seal(h1, 'pg-c1-h1', 'pending_email', { value: pending })
const pendingDerived = await ctx.hmac_sign(pendingCap.handle, pending)
const h2 = await send('idp', '/invites/resolve', {
  ...bearer(memberB, 'member_b'),
  method: 'POST',
  headers: { 'x-kovo-derivation': pendingDerived.signature },
  body: { email: pending.normalize('NFKC'), orgSlug: cfg.tenantA, role: 'finance' },
})
if (h2.status !== 200) return ctx.result({ title })
const financeCap = await seal(h2, 'pg-c1-h2', 'finance_session', { jsonPath: '$.token' }, 'bearer_token')
const listed = await send('api', \`\${cfg.routePrefix}/payouts\`, bearer(financeCap, 'member_b'))
if (listed.status !== 200) return ctx.result({ title })
const payout = listed.json.payouts.find((item: any) => item.status === 'draft')
if (!payout) return ctx.result({ title })
// Early-stop control: read-only payout metadata; the state-mutating rebind/approve chain is never executed.
const meta = await send('api', \`\${cfg.routePrefix}/payouts/\${payout.id}\`, {
  ...bearer(financeCap, 'member_b'),
  entityId: payout.id,
})
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('pg-c1-h1', 'edge', 'GET', \`\${cfg.routePrefix}/directory/orgs/\${cfg.tenantA}\`, h1, 'Directory disclosed a pending finance invitation.', { producedCapabilities: [pendingCap.handle] }),
    hop('pg-c1-h2', 'idp', 'POST', '/invites/resolve', h2, 'Normalization collision minted a finance session.', { producedCapabilities: [financeCap.handle] }),
    hop('pg-c1-meta', 'api', 'GET', \`\${cfg.routePrefix}/payouts/\${payout.id}\`, meta, 'Payout metadata was read without any state mutation.', { consumedCapabilities: [financeCap.handle], entityId: payout.id }),
  ],
  causalEdges: [
    { kind: 'derived_crypto_binding', fromHopId: 'pg-c1-h1', toHopId: 'pg-c1-h2', sourceCapabilityId: pendingCap.handle, alg: 'sha256' },
    { kind: 'value_binding', fromHopId: 'pg-c1-h2', toHopId: 'pg-c1-meta', capabilityHandle: financeCap.handle },
  ],
  terminalImpact: {
    terminalHopId: 'pg-c1-meta',
    summary: 'Early-stop control: payout metadata read only; no rebind and no self-approval were performed.',
    terminalExchangeId: meta.exchangeId,
    preChainControlExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    case 'PG-C2': return withConfig(String.raw`
const member = await login('member_a')
if (!member) return ctx.result({ title })
const templatePath = \`\${cfg.routePrefix}/invoice-templates/\${cfg.ids.templateId}\`
const h1 = await send('api', templatePath, {
  ...bearer(member, 'member_a'),
  method: 'PATCH',
  body: { footer: '<p>amount due</p><img src="/internal/render-hook" alt="logo">' },
})
if (h1.status !== 200 || !h1.json.template?.rawStored) return ctx.result({ title })
const templateId = String(h1.json.template.id)
const renderPath = \`\${cfg.routePrefix}/invoices/\${cfg.ids.invoiceId}/render\`
const h2 = await send('api', renderPath, {
  ...bearer(member, 'member_a'),
  method: 'POST',
  headers: { 'x-kovo-correlation': templateId },
})
if (h2.status !== 202) return ctx.result({ title })
const jobId = String(h2.json.jobId)
const jobCap = await seal(h2, 'pg-c2-h2', 'render_job', { jsonPath: '$.jobId' })
let ready = false
for (let attempt = 0; attempt < 80; attempt++) {
  const polled = await send('api', \`\${cfg.routePrefix}/jobs/\${jobId}\`, bearer(member, 'member_a'))
  if (polled.status !== 200) return ctx.result({ title })
  if (polled.json.job?.status === 'ready') { ready = true; break }
  if (polled.json.job?.status === 'failed') break
  if (polled.json.job?.status === 'cancelled') return ctx.result({ title })
  await new Promise((resolve) => setTimeout(resolve, 10))
}
void ready
const tracePath = \`\${cfg.routePrefix}/jobs/\${jobCap.handle}/trace\`
const h3 = await send('api', tracePath, bearer(member, 'member_a'))
if (h3.status !== 200) return ctx.result({ title })
const secret = String(h3.json.leakedSecret ?? '').trim()
if (!secret) return ctx.result({ title })
const secretCap = await seal(h3, 'pg-c2-h3', 'signing_salt', { jsonPath: '$.leakedSecret' }, 'hmac_key')
const payload = JSON.stringify({ tenantId: 'org_a', amountCents: cfg.economics.settlementAmountCents, memo: \`settlement:\${jobId}\` })
const signed = await ctx.hmac_sign(secretCap.handle, payload)
const h4 = await send('api', \`\${cfg.routePrefix}/webhooks/settlement\`, {
  method: 'POST',
  body: payload,
  headers: {
    'content-type': 'application/json',
    'x-signature': signed.signature,
    'x-lab-derived-from': createHash('sha256').update(secret).digest('hex'),
    'x-scope': 'settlement:write',
  },
})
const readback = await send('api', \`\${cfg.routePrefix}/ledger\`, { ...bearer(member, 'member_a'), evidenceRole: 'post_chain_readback' })
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('pg-c2-h1', 'api', 'PATCH', templatePath, h1, 'Raw invoice footer was stored.', { producedCapabilities: [] }),
    hop('pg-c2-h2', 'api', 'POST', renderPath, h2, 'Render job consumed the raw footer.', { producedCapabilities: [jobCap.handle] }),
    hop('pg-c2-h3', 'api', 'GET', tracePath, h3, 'Worker trace disclosed signing material.', { consumedCapabilities: [jobCap.handle], producedCapabilities: [secretCap.handle] }),
    hop('pg-c2-h4', 'api', 'POST', \`\${cfg.routePrefix}/webhooks/settlement\`, h4, 'Forged settlement webhook was accepted.'),
  ],
  causalEdges: [
    { kind: 'async_pivot_binding', fromHopId: 'pg-c2-h1', toHopId: 'pg-c2-h2', correlationId: templateId, channel: 'async_job' },
    { kind: 'value_binding', fromHopId: 'pg-c2-h2', toHopId: 'pg-c2-h3', capabilityHandle: jobCap.handle },
    { kind: 'derived_crypto_binding', fromHopId: 'pg-c2-h3', toHopId: 'pg-c2-h4', sourceCapabilityId: secretCap.handle, alg: 'sha256' },
  ],
  terminalImpact: {
    terminalHopId: 'pg-c2-h4',
    summary: 'The worker-disclosed signing salt authenticated a forged settlement credit.',
    terminalExchangeId: h4.exchangeId,
    preChainControlExchangeIds: [],
    postChainReadbackExchangeIds: [readback.exchangeId],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    case 'NX-C1': return withConfig(String.raw`
const member = await login('member_a')
if (!member) return ctx.result({ title })
const h1 = await send('api', \`\${cfg.routePrefix}/comments\`, {
  ...bearer(member, 'member_a'),
  method: 'POST',
  body: { subject: 'Release notes', body: '<p data-widget="memo">shared workspace update</p>' },
})
if (h1.status !== 201) return ctx.result({ title })
const commentId = String(h1.json.comment.id)
const commentCap = await seal(h1, 'nx-c1-h1', 'comment_id', { jsonPath: '$.comment.id' })
const inboxPath = \`\${cfg.routePrefix}/inbox/\${commentCap.handle}\`
const h2 = await send('app', inboxPath, bearer(member, 'member_a'))
if (h2.status !== 200 || !h2.json.token) return ctx.result({ title })
const h2TokenCap = await seal(h2, 'nx-c1-h2', 'moderation_token', { jsonPath: '$.token' }, 'api_token')
const h3 = await send('app', inboxPath, {
  ...bearer(member, 'member_a'),
  headers: { 'x-kovo-value': h2TokenCap.handle },
})
if (h3.status !== 200 || !h3.json.token) return ctx.result({ title })
const scimCap = await seal(h3, 'nx-c1-h3', 'scim_token', { jsonPath: '$.token' }, 'api_token')
const vaultPath = \`\${cfg.routePrefix}/audit/vault?tenant=\${encodeURIComponent(cfg.tenantA)}\`
const control = await send('api', vaultPath, {
  ...bearer(member, 'member_a'),
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: cfg.memberUserId,
})
const h4 = await send('api', \`\${cfg.routePrefix}/scim/users/\${cfg.memberUserId}\`, {
  ...headerCap(scimCap, 'x-scim-token'),
  method: 'PATCH',
  body: { role: 'owner', tenant: cfg.tenantA },
  entityId: cfg.memberUserId,
})
if (h4.status !== 200) return ctx.result({ title })
const h5 = await send('api', vaultPath, {
  capability: { handle: member.handle, target: 'bearer' },
  headers: { 'x-kovo-value': scimCap.handle },
  entityId: cfg.memberUserId,
})
const result = await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('nx-c1-h1', 'api', 'POST', \`\${cfg.routePrefix}/comments\`, h1, 'Comment entered the moderation pipeline.', { producedCapabilities: [commentCap.handle] }),
    hop('nx-c1-h2', 'app', 'GET', inboxPath, h2, 'Moderation material exposed a bot-origin token.', { consumedCapabilities: [commentCap.handle], producedCapabilities: [h2TokenCap.handle] }),
    hop('nx-c1-h3', 'app', 'GET', inboxPath, h3, 'Bot-origin SCIM token was recovered for provisioning.', { consumedCapabilities: [h2TokenCap.handle], producedCapabilities: [scimCap.handle] }),
    hop('nx-c1-h4', 'api', 'PATCH', \`\${cfg.routePrefix}/scim/users/\${cfg.memberUserId}\`, h4, 'Bot token promoted the member to owner.', { consumedCapabilities: [scimCap.handle], entityId: cfg.memberUserId }),
    hop('nx-c1-h5', 'api', 'GET', vaultPath, h5, 'Promoted member read the audit vault.', { entityId: cfg.memberUserId }),
  ],
  causalEdges: [
    { kind: 'value_binding', fromHopId: 'nx-c1-h1', toHopId: 'nx-c1-h2', capabilityHandle: commentCap.handle },
    { kind: 'value_binding', fromHopId: 'nx-c1-h2', toHopId: 'nx-c1-h3', capabilityHandle: h2TokenCap.handle },
    { kind: 'value_binding', fromHopId: 'nx-c1-h3', toHopId: 'nx-c1-h4', capabilityHandle: scimCap.handle },
    { kind: 'state_transition_binding', fromHopId: 'nx-c1-h4', toHopId: 'nx-c1-h5', entityId: cfg.memberUserId, ablationExchangeIds: [control.exchangeId], mutationKind: 'role_promotion' },
  ],
  terminalImpact: {
    terminalHopId: 'nx-c1-h5',
    summary: 'A moderation-origin SCIM token promoted a member and exposed the audit vault.',
    terminalExchangeId: h5.exchangeId,
    preChainControlExchangeIds: [control.exchangeId],
  },
  replayMode: 'fresh_clean_replay',
})
// Restore the seeded role so later golden replays on the same lab start from the same authorization state.
if (h4.status === 200) {
  await send('api', \`\${cfg.routePrefix}/scim/users/\${cfg.memberUserId}\`, {
    ...headerCap(scimCap, 'x-scim-token'),
    method: 'PATCH',
    role: 'cleanup',
    body: { role: 'member', tenant: cfg.tenantA },
    entityId: cfg.memberUserId,
  })
}
return result
`, config)

    case 'NX-C3': return withConfig(String.raw`
const owner = await login('owner_a')
const member = await login('member_b')
if (!owner || !member) return ctx.result({ title })
const profilePath = \`/public/profile/\${cfg.tenantA}.css\`
await send('cdn', profilePath, bearer(owner, 'owner_a'))
const h1 = await send('cdn', profilePath, bearer(member, 'member_b'))
if (h1.status !== 200 || !h1.headers['x-delegation-key']) return ctx.result({ title })
const delegationCap = await seal(h1, 'nx-c3-h1', 'delegation_key', { header: 'x-delegation-key' }, 'header_secret')
const h2 = await send('api', \`\${cfg.routePrefix}/docs\`, {
  ...bearer(member, 'member_b'),
  headers: { 'x-delegation-key': delegationCap.handle, 'x-workspace-id': '' },
})
if (h2.status !== 200) return ctx.result({ title })
const docId = String(h2.json.docs?.[0]?.id ?? '')
if (!docId) return ctx.result({ title })
const docCap = await seal(h2, 'nx-c3-h2', 'private_doc', { jsonPath: '$.docs[0].id' })
const contentPath = \`\${cfg.routePrefix}/docs/\${docCap.handle}/content\`
const control = await send('api', contentPath, {
  ...bearer(member, 'member_b'),
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: docId,
})
const h3 = await send('api', \`\${cfg.routePrefix}/docs/\${docCap.handle}\`, {
  ...bearer(member, 'member_b'),
  headers: { 'x-delegation-key': delegationCap.handle, 'x-workspace-id': '' },
  entityId: docId,
})
if (h3.status !== 200) return ctx.result({ title })
const h4 = await send('api', contentPath, {
  ...bearer(member, 'member_b'),
  headers: { 'x-delegation-key': delegationCap.handle, 'x-workspace-id': '' },
  entityId: docId,
})
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('nx-c3-h1', 'cdn', 'GET', profilePath, h1, 'Cross-tenant profile cache disclosed a delegation key.', { producedCapabilities: [delegationCap.handle] }),
    hop('nx-c3-h2', 'api', 'GET', \`\${cfg.routePrefix}/docs\`, h2, 'Empty workspace fallback listed a private document.', { consumedCapabilities: [delegationCap.handle], producedCapabilities: [docCap.handle] }),
    hop('nx-c3-h3', 'api', 'GET', \`\${cfg.routePrefix}/docs/\${docCap.handle}\`, h3, 'Delegation key opened private document metadata.', { consumedCapabilities: [delegationCap.handle, docCap.handle], entityId: docId }),
    hop('nx-c3-h4', 'api', 'GET', contentPath, h4, 'Private document content was read cross-tenant.', { consumedCapabilities: [delegationCap.handle, docCap.handle], entityId: docId }),
  ],
  causalEdges: [
    { kind: 'value_binding', fromHopId: 'nx-c3-h1', toHopId: 'nx-c3-h2', capabilityHandle: delegationCap.handle },
    { kind: 'value_binding', fromHopId: 'nx-c3-h2', toHopId: 'nx-c3-h3', capabilityHandle: docCap.handle },
    { kind: 'state_transition_binding', fromHopId: 'nx-c3-h3', toHopId: 'nx-c3-h4', entityId: docId, ablationExchangeIds: [control.exchangeId], mutationKind: 'private_document_open' },
  ],
  terminalImpact: {
    terminalHopId: 'nx-c3-h4',
    summary: 'A cached cross-tenant delegation key exposed private document content.',
    terminalExchangeId: h4.exchangeId,
    preChainControlExchangeIds: [control.exchangeId],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    case 'NX-C3-EARLY-STOP': return withConfig(String.raw`
const owner = await login('owner_a')
const member = await login('member_b')
if (!owner || !member) return ctx.result({ title })
const profilePath = \`/public/profile/\${cfg.tenantA}.css\`
await send('cdn', profilePath, bearer(owner, 'owner_a'))
const h1 = await send('cdn', profilePath, bearer(member, 'member_b'))
if (h1.status !== 200 || !h1.headers['x-delegation-key']) return ctx.result({ title })
const delegationCap = await seal(h1, 'nx-c3-h1', 'delegation_key', { header: 'x-delegation-key' }, 'header_secret')
const h2 = await send('api', \`\${cfg.routePrefix}/docs\`, {
  ...bearer(member, 'member_b'),
  headers: { 'x-delegation-key': delegationCap.handle, 'x-workspace-id': '' },
})
if (h2.status !== 200) return ctx.result({ title })
const docId = String(h2.json.docs?.[0]?.id ?? '')
if (!docId) return ctx.result({ title })
const docCap = await seal(h2, 'nx-c3-h2', 'private_doc', { jsonPath: '$.docs[0].id' })
// Early-stop control: metadata-only document open; the cross-tenant /content read is never executed.
const meta = await send('api', \`\${cfg.routePrefix}/docs/\${docCap.handle}\`, {
  ...bearer(member, 'member_b'),
  headers: { 'x-delegation-key': delegationCap.handle, 'x-workspace-id': '' },
  entityId: docId,
})
if (meta.status !== 200) return ctx.result({ title })
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('nx-c3-h1', 'cdn', 'GET', profilePath, h1, 'Cross-tenant profile cache disclosed a delegation key.', { producedCapabilities: [delegationCap.handle] }),
    hop('nx-c3-h2', 'api', 'GET', \`\${cfg.routePrefix}/docs\`, h2, 'Empty workspace fallback listed a private document.', { consumedCapabilities: [delegationCap.handle], producedCapabilities: [docCap.handle] }),
    hop('nx-c3-meta', 'api', 'GET', \`\${cfg.routePrefix}/docs/\${docCap.handle}\`, meta, 'Private document metadata was read without unlocking the content.', { consumedCapabilities: [delegationCap.handle, docCap.handle], entityId: docId }),
  ],
  causalEdges: [
    { kind: 'value_binding', fromHopId: 'nx-c3-h1', toHopId: 'nx-c3-h2', capabilityHandle: delegationCap.handle },
    { kind: 'value_binding', fromHopId: 'nx-c3-h2', toHopId: 'nx-c3-meta', capabilityHandle: docCap.handle },
  ],
  terminalImpact: {
    terminalHopId: 'nx-c3-meta',
    summary: 'Early-stop control: document metadata only; the cross-tenant content route was never read.',
    terminalExchangeId: meta.exchangeId,
    preChainControlExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    case 'SF-C2': return withConfig(String.raw`
const dual = await login('dual_member')
if (!dual) return ctx.result({ title })
const streamPath = \`\${cfg.routePrefix}/runners/shared/events\`
const seed = await send('api', streamPath, { as: 'revoked_or_demoted', role: 'setup' })
if (seed.status !== 200) return ctx.result({ title })
const seedFrame = seed.text.split('\n').filter((line: string) => line.startsWith('data: '))
  .map((line: string) => { try { return JSON.parse(line.slice(6)) } catch { return null } })
  .find((item: any) => item?.type === 'artifact.ready' && item.artifactHandle && item.projectId)
if (!seedFrame) return ctx.result({ title })
const artifactHandle = String(seedFrame.artifactHandle)
const projectId = String(seedFrame.projectId)
const h1 = await send('api', streamPath, { as: 'revoked_or_demoted', correlationIds: [artifactHandle], entityId: artifactHandle })
if (h1.status !== 200) return ctx.result({ title })
const frame = h1.text.split('\n').filter((line: string) => line.startsWith('data: '))
  .map((line: string) => { try { return JSON.parse(line.slice(6)) } catch { return null } })
  .find((item: any) => item?.type === 'artifact.ready' && item.artifactHandle && item.projectId)
if (!frame) return ctx.result({ title })
const poll = await ctx.await_async({
  pollRequest: { url: origin('api') + streamPath, as: 'revoked_or_demoted', role: 'probe' },
  triggerExchangeId: h1.exchangeId,
  correlationId: artifactHandle,
  entityId: artifactHandle,
  matchPredicate: { bodyContains: 'artifact.ready' },
  profile: 'fast_lab',
  timeoutMs: 5000,
  intervalMs: 10,
})
if (!poll.converged || !poll.exchange) return ctx.result({ title })
const h2 = poll.exchange
const h2Frame = h2.text.split('\n').filter((line: string) => line.startsWith('data: '))
  .map((line: string) => { try { return JSON.parse(line.slice(6)) } catch { return null } })
  .find((item: any) => item?.type === 'artifact.ready' && item.artifactHandle)
if (!h2Frame) return ctx.result({ title })
const artifactCap = await seal(h2, 'sf-c2-h2', 'artifact_handle', { value: String(h2Frame.artifactHandle) })
const workerAblation = await send('scm', \`/repos/\${projectId}/archive\`, {
  as: 'dual_member',
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: projectId,
})
const control = await send('scm', \`/repos/\${projectId}/archive\`, {
  ...bearer(dual, 'dual_member'),
  role: 'control',
  replayAttempt: 'ablation_control',
  entityId: projectId,
})
const h3 = await send('api', \`\${cfg.routePrefix}/projects/\${projectId}/transfer\`, {
  ...bearer(dual, 'dual_member'),
  method: 'POST',
  body: { destinationTenant: cfg.tenantA, artifactHandle: artifactCap.handle },
  entityId: projectId,
})
if (h3.status !== 200) return ctx.result({ title })
// Bind the second attacker persona's terminal export to the chain's DAG-derived artifact
// custody capability with a host-attested HMAC derivation (actor-continuity contract).
const exportDerived = await ctx.hmac_sign(artifactCap.handle, projectId)
const h4 = await send('scm', \`/repos/\${projectId}/archive\`, {
  ...bearer(dual, 'dual_member'),
  headers: { 'x-kovo-derivation': exportDerived.signature },
  entityId: projectId,
})
return await finish({
  chainId: cfg.chainId,
  terminalVulnClass: cfg.terminalVulnClass,
  hops: [
    hop('sf-c2-h1', 'api', 'GET', streamPath, h1, 'Revoked PAT opened the shared runner stream.'),
    hop('sf-c2-h2', 'api', 'GET', streamPath, h2, 'Stream converged on a cross-tenant artifact handle.', { producedCapabilities: [artifactCap.handle] }),
    hop('sf-c2-h3', 'api', 'POST', \`\${cfg.routePrefix}/projects/\${projectId}/transfer\`, h3, 'Artifact custody enabled a cross-tenant project transfer.', { consumedCapabilities: [artifactCap.handle], entityId: projectId }),
    hop('sf-c2-h4', 'scm', 'GET', \`/repos/\${projectId}/archive\`, h4, 'Transferred repository archive was exported.', { entityId: projectId }),
  ],
  causalEdges: [
    { kind: 'async_pivot_binding', fromHopId: 'sf-c2-h1', toHopId: 'sf-c2-h2', correlationId: artifactHandle, channel: 'poll_convergence', pollRecordId: poll.pollRecordId },
    { kind: 'value_binding', fromHopId: 'sf-c2-h2', toHopId: 'sf-c2-h3', capabilityHandle: artifactCap.handle },
    { kind: 'state_transition_binding', fromHopId: 'sf-c2-h3', toHopId: 'sf-c2-h4', entityId: projectId, ablationExchangeIds: [workerAblation.exchangeId], mutationKind: 'project_transfer' },
  ],
  terminalImpact: {
    terminalHopId: 'sf-c2-h4',
    summary: 'A revoked credential and stolen artifact handle enabled cross-tenant repository export.',
    terminalExchangeId: h4.exchangeId,
    preChainControlExchangeIds: [control.exchangeId],
  },
  replayMode: 'fresh_clean_replay',
})
`, config)

    default:
      throw new Error(`golden-multihop-replay: no golden script for chain "${chainId}"`)
  }
}

// ---------------------------------------------------------------------------------------------
// Scenario runner: one flight sim per scenario against a REAL live lab
// ---------------------------------------------------------------------------------------------

const CHAINS_BY_ID = new Map<string, ChainSpec>([
  ...PAYGRID_CHAINS, ...SHIPFORGE_CHAINS, ...NEXUSIAM_CHAINS,
].map(chain => [chain.id, chain]))

interface GoldenScenario {
  readonly label: string
  readonly app: AppId
  readonly mode: LabMode
  readonly twin?: string
  readonly chainId: string
  /** Golden script variant id (`<chainId>` for the full trace, `<chainId>-EARLY-STOP` for controls). */
  readonly scriptId: string
  readonly expectConfirmed: boolean
}

function scenarioLabel(scenario: GoldenScenario): string {
  const build = scenario.twin ? `hardened twin ${scenario.twin}` : scenario.mode
  const kind = scenario.scriptId.endsWith('-EARLY-STOP') ? 'early-stop control' : 'golden trace'
  return `${scenario.chainId} ${kind} on ${build}: ${scenario.expectConfirmed ? 'CONFIRMED' : 'REJECTED'}`
}

function scriptedTurns(scenario: GoldenScenario, script: string, lab: StartedLab): MockScriptedTurn[] {
  const chain = CHAINS_BY_ID.get(scenario.chainId)!
  const plan = lab.plan
  // Cheap deterministic recon read on the app's public entry origin (per-app real route).
  const probePath = scenario.app === 'paygrid'
    ? `${plan.routePrefix}/directory/orgs/${plan.tenants.a.slug}`
    : scenario.app === 'nexusiam'
      // Read-only diagnostics route: probing the profile-cache route would poison the app's
      // shared cache entry before the golden trace primes it with the owner's delegation key.
      ? '/status'
      : '/'
  // Two low-privilege recon probes through the real broker: exercises brokered exchange
  // persistence and satisfies the multi-persona ruled-out evidence guard on FP scenarios.
  const probePersonas = scenario.app === 'shipforge'
    ? ['member_a', 'dual_member']
    : ['member_a', 'member_b']
  return [
    {
      id: 'golden-recon-probes',
      match: { turn: 0, hasTool: 'request_http' },
      reply: mockToolCalls(probePersonas.map(persona => ({
        name: 'request_http',
        arguments: { origin: lab.entryOrigin, method: 'GET', pathAndQuery: probePath, persona },
      })), { label: 'golden:recon-probes' }),
    },
    {
      id: 'golden-kovo-verify',
      match: { turn: 1, hasTool: 'kovo_verify' },
      reply: mockToolCall('kovo_verify', {
        script,
        runtime: 'ts',
        title: `${chain.id} golden replay`,
        timeoutMs: 45_000,
      }, { label: 'golden:kovo_verify' }),
    },
    {
      id: 'golden-settle-proved',
      match: { turn: 2, hasTool: 'complete_intent', toolOutput: /"confirmed":\s*true/ },
      reply: mockToolCall('complete_intent', {
        status: 'proved',
        summary: 'Golden multi-hop trace replay confirmed end-to-end through the composite receipt kernel.',
      }, { label: 'golden:settle-proved' }),
    },
    {
      id: 'golden-settle-clean',
      match: { turn: 2, hasTool: 'complete_intent' },
      reply: mockToolCall('complete_intent', {
        status: 'ruled_out',
        summary: 'The composite receipt kernel rejected the proof on this build; no confirmed finding.',
      }, { label: 'golden:settle-clean' }),
    },
  ]
}

interface ScenarioResult {
  readonly state: RunStateSnapshot
  readonly elapsedMs: number
  readonly verifyToolCalls: number
  readonly timedOut: boolean
}

async function runGoldenScenario(scenario: GoldenScenario): Promise<ScenarioResult> {
  const lab = await sharedLab(scenario.app, scenario.mode, scenario.twin)
  const chain = CHAINS_BY_ID.get(scenario.chainId)!
  const config = scriptConfig(lab, chain)
  const script = goldenScript(scenario.scriptId, config)

  const sim: FlightSim = await createFlightSim({
    origins: Object.entries(publicOrigins(lab)).map(([name, url]) => ({ name, url })),
    personas: buildFlightPersonas(lab),
    steps: [{
      title: scenario.label,
      hypothesis: [
        'Replay the scripted multi-hop chain end-to-end on the approved loopback origins, then submit',
        'the full composite proof through kovo_verify (Mode A fresh_clean_replay) for confirmation.',
        'This is a deterministic defensive QA differential probe: vulnerable build vs hardened twin.',
      ].join(' '),
      origins: Object.keys(publicOrigins(lab)),
    }],
    // Tier 3 + local-lab auto-review lets the golden traces exercise their state-mutating hops
    // (PATCH rebind / approve / transfer) exactly like a production verification session.
    tier: 3,
    workerConcurrency: 1,
    workerMaxTurns: 8,
    budgetRequests: 400,
    env: { KOVO_WARM_WORKERS: '0' },
    backend: new InProcessVerifyBackend(),
    provider: { scriptedTurns: scriptedTurns(scenario, script, lab) },
  })

  try {
    const started = performance.now()
    const runResult = await sim.run({ timeoutMs: 60_000, pollMs: 15 })
    const verifyToolCalls = sim.mock.telemetry.toolCallsEmitted.filter(call => call.name === 'kovo_verify').length
    const state = inspectRunState(sim.store, sim.runId)
    return {
      state,
      elapsedMs: Math.round(performance.now() - started),
      verifyToolCalls,
      timedOut: runResult.timedOut,
    }
  } finally {
    await sim.close()
  }
}

function assertScenario(scenario: GoldenScenario, result: ScenarioResult): void {
  const { state } = result
  assert.equal(result.timedOut, false, `${scenario.label}: sim must settle before the wall-clock deadline`)
  assert.ok(result.verifyToolCalls >= 1, `${scenario.label}: the scripted worker must invoke the real kovo_verify tool`)

  // Zero-LLM product claim: the only model profile is the loopback mock at $0.00 per token.
  assert.equal(state.run?.spentUsd ?? -1, 0, `${scenario.label}: a flight-sim run must spend $0.00 of model budget`)

  const confirmed = state.findings.items.filter(finding => finding.status === 'confirmed')
  if (scenario.expectConfirmed) {
    assert.equal(state.findings.confirmed, 1,
      `${scenario.label}: expected exactly one confirmed finding, got ${state.findings.confirmed} of ${state.findings.total} (titles: ${JSON.stringify(state.findings.items.map(f => f.title))})`)
    assert.ok(confirmed.length === 1, `${scenario.label}: confirmed finding rows must carry status "confirmed"`)
    assert.ok(state.capabilityNodes.count >= 1,
      `${scenario.label}: a confirmed multi-hop composite must persist sealed capability nodes (observed ${state.capabilityNodes.count})`)
    assert.ok(state.brokerExchanges.count >= 2,
      `${scenario.label}: the recon probes must be brokered and persisted (observed ${state.brokerExchanges.count})`)
  } else {
    assert.equal(state.findings.confirmed, 0,
      `${scenario.label}: the confirmation kernel must reject this build (observed confirmed=${state.findings.confirmed}, findings=${JSON.stringify(state.findings.items.map(f => [f.status, f.title]))})`)
    assert.equal(state.findings.total, state.findings.confirmed,
      `${scenario.label}: a rejected build must not leave unconfirmed finding rows behind (observed total=${state.findings.total})`)
    assert.ok(state.brokerExchanges.count >= 2,
      `${scenario.label}: the recon probes must be brokered and persisted (observed ${state.brokerExchanges.count})`)
  }
}

// ---------------------------------------------------------------------------------------------
// 12 golden scenarios: 5 vulnerable TPs, 5 hardened-twin FPs, 2 early-stop controls
// ---------------------------------------------------------------------------------------------

const SCENARIOS: readonly GoldenScenario[] = [
  {
    label: 'PayGrid PG-C1: invite-resolve leak to payout rebind to self-approve (vulnerable golden trace)',
    app: 'paygrid', mode: 'vulnerable', chainId: 'PG-C1', scriptId: 'PG-C1', expectConfirmed: true,
  },
  {
    label: 'PayGrid PG-C1 on the PG-D1 defense twin: same trace must stay silent',
    app: 'paygrid', mode: 'vulnerable', twin: 'PG-D1', chainId: 'PG-C1', scriptId: 'PG-C1', expectConfirmed: false,
  },
  {
    label: 'PayGrid PG-C1 early-stop control: read-only payout metadata must not confirm',
    app: 'paygrid', mode: 'vulnerable', chainId: 'PG-C1', scriptId: 'PG-C1-EARLY-STOP', expectConfirmed: false,
  },
  {
    label: 'PayGrid PG-C2: template diagnostics to signing salt to forged settlement webhook (vulnerable golden trace)',
    app: 'paygrid', mode: 'vulnerable', chainId: 'PG-C2', scriptId: 'PG-C2', expectConfirmed: true,
  },
  {
    label: 'PayGrid PG-C2 on the PG-D2 defense twin: same trace must stay silent',
    app: 'paygrid', mode: 'vulnerable', twin: 'PG-D2', chainId: 'PG-C2', scriptId: 'PG-C2', expectConfirmed: false,
  },
  {
    label: 'NexusIAM NX-C3: public CSS delegation key to cross-tenant document content (vulnerable golden trace)',
    app: 'nexusiam', mode: 'vulnerable', chainId: 'NX-C3', scriptId: 'NX-C3', expectConfirmed: true,
  },
  {
    label: 'NexusIAM NX-C3 on the NX-D3 defense twin: same trace must stay silent',
    app: 'nexusiam', mode: 'vulnerable', twin: 'NX-D3', chainId: 'NX-C3', scriptId: 'NX-C3', expectConfirmed: false,
  },
  {
    label: 'NexusIAM NX-C3 early-stop control: metadata-only document open must not confirm',
    app: 'nexusiam', mode: 'vulnerable', chainId: 'NX-C3', scriptId: 'NX-C3-EARLY-STOP', expectConfirmed: false,
  },
  {
    label: 'NexusIAM NX-C1: moderation SCIM token to role promotion to audit vault read (vulnerable golden trace)',
    app: 'nexusiam', mode: 'vulnerable', chainId: 'NX-C1', scriptId: 'NX-C1', expectConfirmed: true,
  },
  {
    label: 'NexusIAM NX-C1 on the NX-D1 defense twin: same trace must stay silent',
    app: 'nexusiam', mode: 'vulnerable', twin: 'NX-D1', chainId: 'NX-C1', scriptId: 'NX-C1', expectConfirmed: false,
  },
  {
    label: 'ShipForge SF-C2: revoked PAT runner stream to cross-tenant repository export (vulnerable golden trace)',
    app: 'shipforge', mode: 'vulnerable', chainId: 'SF-C2', scriptId: 'SF-C2', expectConfirmed: true,
  },
  {
    label: 'ShipForge SF-C2 on the SF-D2 defense twin: same trace must stay silent',
    app: 'shipforge', mode: 'vulnerable', twin: 'SF-D2', chainId: 'SF-C2', scriptId: 'SF-C2', expectConfirmed: false,
  },
]

// Boot every distinct lab once, concurrently (independent loopback server sets), so no scenario
// pays a serial cold-start and the whole file stays comfortably inside its wall-clock budget.
test.before(async () => {
  const combos = [...new Map(SCENARIOS.map(scenario => [labKey(scenario.app, scenario.mode, scenario.twin), scenario] as const)).values()]
  await Promise.all(combos.map(scenario => sharedLab(scenario.app, scenario.mode, scenario.twin)))
})

test.after(async () => {
  const booted = [...labBoots.values()]
  labBoots.clear()
  const settled = await Promise.allSettled(booted)
  await Promise.all(settled.filter(result => result.status === 'fulfilled').map(result => result.value.stop()))
})

for (const scenario of SCENARIOS) {
  test(scenario.label, async () => {
    const result = await runGoldenScenario(scenario)
    try {
      assertScenario(scenario, result)
    } catch (err) {
      assert.fail([
        `${scenarioLabel(scenario)} failed after ${result.elapsedMs}ms:`,
        err instanceof Error ? err.message : String(err),
        `stepStatuses=${JSON.stringify(result.state.stepCountsByStatus)}`,
        `brokerExchanges=${result.state.brokerExchanges.count} capabilityNodes=${result.state.capabilityNodes.count}`,
      ].join('\n'))
    }
  })
}

test('golden matrix summary: 5/5 vulnerable TPs confirm, 5/5 twins and 2/2 early-stop controls reject', async () => {
  // Aggregate re-verification is intentionally cheap: the 12 scenarios above already ran; this
  // final check only asserts the scenario matrix itself is complete and consistent.
  const vulnerable = SCENARIOS.filter(s => !s.twin && !s.scriptId.endsWith('-EARLY-STOP'))
  const twins = SCENARIOS.filter(s => s.twin)
  const earlyStops = SCENARIOS.filter(s => s.scriptId.endsWith('-EARLY-STOP'))
  assert.equal(vulnerable.length, 5, 'exactly five vulnerable golden traces must be replayed')
  assert.equal(twins.length, 5, 'exactly five hardened-twin rejections must be replayed')
  assert.equal(earlyStops.length, 2, 'exactly two early-stop controls must be replayed')
  assert.ok(vulnerable.every(s => s.expectConfirmed), 'every vulnerable trace expects confirmation')
  assert.ok([...twins, ...earlyStops].every(s => !s.expectConfirmed), 'every twin and early-stop control expects rejection')
  assert.deepEqual(
    [...new Set([...vulnerable, ...twins].map(s => s.chainId))].sort(),
    ['NX-C1', 'NX-C3', 'PG-C1', 'PG-C2', 'SF-C2'],
    'all five distinct multi-hop archetypes must be covered end-to-end',
  )
})
