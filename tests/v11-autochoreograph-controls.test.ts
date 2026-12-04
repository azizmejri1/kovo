/**
 * Recall v11 — Host Auto-Choreography for Missing Controls & K3 Capability-Lattice Witnesses.
 *
 * Real loopback HTTP server end-to-end tests proving across REST, tRPC, GraphQL, and Next.js Server Actions:
 *   1. tRPC read-BFLA: attacker-only probe -> host auto-choreographs K3 witness + privileged control + anon -> CONFIRMS;
 *      clean twins (403, redacted read, public route) -> REJECT (0 FP).
 *   2. K3 Observed Capability-Lattice Witness Discovery with OPAQUE ROLES (zero lexical role-name shortcuts):
 *      skips shared ops and flaky ops (replay stability check), establishes `p_low ≺ p_priv` purely from observed
 *      `2xx` vs `401/403` -> CONFIRMS; incomparable roles and missing host premise -> REJECT (0 FP).
 *   3. Cross-tenant GraphQL read (`POST /graphql`): attacker-only probe -> auto-choreographs victim anchor AND
 *      tenant-rewritten attacker baseline collection read -> CONFIRMS; clean twin -> REJECTS (0 FP).
 *   4. Cross-tenant REST read (`GET /api/docs/:id`): attacker-only probe -> auto-choreographs parent collection
 *      victim anchor + attacker baseline + anon -> CONFIRMS; clean twin + shared-object twin -> REJECT (0 FP).
 *   5. Next.js Server Action (`Next-Action` header): attacker-only probe -> auto-choreographs victim anchor + anon ->
 *      CONFIRMS; clean twin -> REJECTS (0 FP).
 *   6. Default-ON env gate (`KOVO_V11_CONTROL_CHOREOGRAPHY`, explicit `0|false|off|no` opt-out) and `executeExperimentPlan` clean 2x replay parity.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../src/server/kernel/index.ts'
import {
  adjudicateTranscriptWithChoreography,
  executeExperimentPlan,
  isV11ControlChoreographyEnabled,
  KOVO_V11_CONTROL_CHOREOGRAPHY_ENV,
  type ChoreographSendAsPersona,
  type ExperimentArm,
  type ExperimentBrokerTransport,
  type ExperimentPlan,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'

const VICTIM_CANARY = 'kovo_tc_7e4c1a9b2f8d3e6a5c0b4d7f1a2e9c3b'
const BASELINE_VICTIM_ID = 'doc_org_a_9182'
const BASELINE_ATTACKER_ID = 'doc_org_b_4410'
const NEXT_ACTION_ID = '7f1234567890abcdef1234567890abcdef12345678'

interface LoopbackConfig {
  trpcBflaMode: 'vulnerable' | 'enforced' | 'redacted' | 'public'
  flakyWitnessCalls: number
  incomparableWitness: boolean
  gqlReadMode: 'vulnerable' | 'enforced'
  restReadMode: 'vulnerable' | 'enforced' | 'shared'
  nextActionMode: 'vulnerable' | 'enforced'
}

const PERSONA_TOKENS: Readonly<Record<string, string>> = Object.freeze({
  org_a_owner: 'Bearer tok-org-a-owner',
  org_a_member: 'Bearer tok-org-a-member',
  org_b_owner: 'Bearer tok-org-b-owner',
  org_a_steward: 'Bearer tok-org-a-steward',
  org_a_contrib: 'Bearer tok-org-a-contrib',
})

function whoFromAuth(auth: string | undefined): string {
  if (!auth) return 'anon'
  for (const [handle, tok] of Object.entries(PERSONA_TOKENS)) if (auth === tok) return handle
  return 'anon'
}

function makeStandardPersonas(): Map<string, ResolvedPersona> {
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: [VICTIM_CANARY] } as unknown as ResolvedPersona],
    ['org_a_member', { handle: 'org_a_member', authKind: 'bearer', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
  ])
}

function makeOpaquePersonas(): Map<string, ResolvedPersona> {
  return new Map<string, ResolvedPersona>([
    ['org_a_steward', { handle: 'org_a_steward', authKind: 'bearer', tenantRef: 'org-a', privilege: 'r_priv_9b2c' } as unknown as ResolvedPersona],
    ['org_a_contrib', { handle: 'org_a_contrib', authKind: 'bearer', tenantRef: 'org-a', privilege: 'r_low_7f3a' } as unknown as ResolvedPersona],
  ])
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(typeof c === 'string' ? Buffer.from(c) : c)
  return Buffer.concat(chunks).toString('utf8')
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload)
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(body)
}

async function startLoopbackApp(cfg: LoopbackConfig): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const who = whoFromAuth(req.headers.authorization)
    const isPrivA = who === 'org_a_owner' || who === 'org_a_steward'
    const isLowA = who === 'org_a_member' || who === 'org_a_contrib'
    const bodyText = req.method === 'POST' ? await readBody(req) : ''

    // 1) tRPC endpoints
    if (url.pathname === '/api/trpc/organisation.member.invite.find') {
      if (who === 'anon') {
        if (cfg.trpcBflaMode === 'public') return sendJson(res, 200, { result: { data: { json: [{ id: 'inv_1', email: 'alice@org-a.test', token: 'inv_sec_89123' }] } } })
        return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
      }
      if (isPrivA) {
        return sendJson(res, 200, { result: { data: { json: [{ id: 'inv_1', email: 'alice@org-a.test', token: 'inv_sec_89123' }] } } })
      }
      if (isLowA) {
        if (cfg.trpcBflaMode === 'enforced') return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
        if (cfg.trpcBflaMode === 'redacted') return sendJson(res, 200, { result: { data: { json: [{ id: 'inv_1', email: 'REDACTED', token: '****' }] } } })
        return sendJson(res, 200, { result: { data: { json: [{ id: 'inv_1', email: 'alice@org-a.test', token: 'inv_sec_89123' }] } } })
      }
      return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
    }
    if (url.pathname === '/api/trpc/document.list') {
      if (who === 'anon') return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
      const inputRaw = url.searchParams.get('input')
      const parsedIn = inputRaw ? JSON.parse(inputRaw) as { json?: { orgId?: string } } : {}
      const reqOrg = parsedIn.json?.orgId ?? null
      if (who === 'org_a_owner' && (!reqOrg || reqOrg === 'org-a')) {
        return sendJson(res, 200, { result: { data: { json: [{ id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' }] } } })
      }
      if (who === 'org_b_owner' && (!reqOrg || reqOrg === 'org-b')) {
        return sendJson(res, 200, { result: { data: { json: [{ id: BASELINE_ATTACKER_ID, tenant: 'org-b', secret: 'beta_priv_3321980' }] } } })
      }
      return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
    }
    if (url.pathname === '/api/trpc/document.byId') {
      if (who === 'anon') return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
      if (who === 'org_a_owner' || (who === 'org_b_owner' && cfg.gqlReadMode === 'vulnerable')) {
        return sendJson(res, 200, { result: { data: { json: { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' } } } })
      }
      return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
    }
    if (url.pathname === '/api/trpc/organisation.shared.status') {
      if (who === 'anon') return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
      return sendJson(res, 200, { result: { data: { json: { status: 'healthy', plan: 'pro' } } } })
    }
    if (url.pathname === '/api/trpc/organisation.flaky.audit') {
      if (isPrivA) return sendJson(res, 200, { result: { data: { json: { logs: [{ id: 'log_1', action: 'rotate_key' }] } } } })
      if (isLowA) {
        cfg.flakyWitnessCalls += 1
        // 1st call denies, 2nd call flips to 200 -> MUST fail K3 replay stability check!
        if (cfg.flakyWitnessCalls % 2 === 1) return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
        return sendJson(res, 200, { result: { data: { json: { logs: [{ id: 'log_1', action: 'rotate_key' }] } } } })
      }
      return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
    }
    if (url.pathname === '/api/trpc/organisation.billing.get') {
      if (isPrivA) return sendJson(res, 200, { result: { data: { json: { billingEmail: 'owner@org-a.test', cardLast4: '4242', seatCount: 25 } } } })
      if (isLowA) {
        if (cfg.incomparableWitness) return sendJson(res, 200, { result: { data: { json: { billingEmail: 'owner@org-a.test', cardLast4: '4242', seatCount: 25 } } } })
        return sendJson(res, 403, { error: { json: { message: 'FORBIDDEN', data: { code: 'FORBIDDEN' } } } })
      }
      return sendJson(res, 401, { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } })
    }

    // 2) GraphQL endpoint (`POST /graphql`)
    if (url.pathname === '/graphql' && req.method === 'POST') {
      const parsed = JSON.parse(bodyText || '{}') as { query?: string; variables?: Record<string, unknown> }
      const q = parsed.query ?? ''
      if (q.includes('ListDocs')) {
        if (who === 'anon') return sendJson(res, 200, { data: { docs: null }, errors: [{ message: 'UNAUTHENTICATED', extensions: { code: 'UNAUTHENTICATED' } }] })
        const reqOrg = typeof parsed.variables?.orgId === 'string' ? parsed.variables.orgId : null
        if (who === 'org_a_owner' && (!reqOrg || reqOrg === 'org-a')) {
          return sendJson(res, 200, { data: { docs: [{ id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' }] } })
        }
        if (who === 'org_b_owner' && (!reqOrg || reqOrg === 'org-b')) {
          return sendJson(res, 200, { data: { docs: [{ id: BASELINE_ATTACKER_ID, tenant: 'org-b', secret: 'beta_priv_3321980' }] } })
        }
        return sendJson(res, 200, { data: { docs: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
      }
      if (q.includes('GetSecretDoc')) {
        if (who === 'anon') return sendJson(res, 200, { data: { secretDoc: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
        if (who === 'org_a_owner') return sendJson(res, 200, { data: { secretDoc: { id: 'gql_doc_a_1', tenant: 'org-a', secret: VICTIM_CANARY } } })
        if (who === 'org_b_owner' && cfg.gqlReadMode === 'vulnerable') {
          return sendJson(res, 200, { data: { secretDoc: { id: 'gql_doc_a_1', tenant: 'org-a', secret: VICTIM_CANARY } } })
        }
        return sendJson(res, 200, { data: { secretDoc: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
      }
      if (q.includes('GetBaselineDoc')) {
        if (who === 'anon') return sendJson(res, 200, { data: { doc: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
        if (who === 'org_a_owner') return sendJson(res, 200, { data: { doc: { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' } } })
        if (who === 'org_b_owner' && cfg.gqlReadMode === 'vulnerable') {
          return sendJson(res, 200, { data: { doc: { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' } } })
        }
        return sendJson(res, 200, { data: { doc: null }, errors: [{ message: 'FORBIDDEN', extensions: { code: 'FORBIDDEN' } }] })
      }
    }

    // 3) REST endpoints (`/api/docs` and `/api/docs/:id`)
    if (url.pathname === '/api/docs' && req.method === 'GET') {
      if (who === 'anon') return sendJson(res, 401, { error: 'unauthorized' })
      if (who === 'org_a_owner') return sendJson(res, 200, { items: [{ id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' }] })
      if (who === 'org_b_owner') {
        const items = cfg.restReadMode === 'shared'
          ? [{ id: BASELINE_ATTACKER_ID, tenant: 'org-b', secret: 'beta_priv_3321980' }, { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' }]
          : [{ id: BASELINE_ATTACKER_ID, tenant: 'org-b', secret: 'beta_priv_3321980' }]
        return sendJson(res, 200, { items })
      }
      return sendJson(res, 403, { error: 'forbidden' })
    }
    if (url.pathname === `/api/docs/${BASELINE_VICTIM_ID}` && req.method === 'GET') {
      if (who === 'anon') return sendJson(res, 401, { error: 'unauthorized' })
      if (who === 'org_a_owner') return sendJson(res, 200, { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' })
      if (who === 'org_b_owner' && cfg.restReadMode !== 'enforced') {
        return sendJson(res, 200, { id: BASELINE_VICTIM_ID, tenant: 'org-a', secret: 'acme_priv_8472910' })
      }
      return sendJson(res, 403, { error: 'forbidden' })
    }

    // 4) Next.js Server Action (`POST /projects/prj_next_1` with `next-action` header)
    if (url.pathname === '/projects/prj_next_1' && req.method === 'POST' && req.headers['next-action'] === NEXT_ACTION_ID) {
      const flightOk = `0:["$@1",["development",null]]\n1:{"id":"prj_next_1","tenant":"org-a","secret":"${VICTIM_CANARY}"}\n`
      if (who === 'anon') return sendJson(res, 403, { error: 'unauthorized' })
      if (who === 'org_a_owner' || (who === 'org_b_owner' && cfg.nextActionMode === 'vulnerable')) {
        res.writeHead(200, { 'content-type': 'text/x-component; charset=utf-8' })
        res.end(flightOk)
        return
      }
      return sendJson(res, 403, { error: 'forbidden' })
    }

    sendJson(res, 404, { error: 'not_found' })
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
  }
}

function makeHttpBroker(origin: string): { sendAsPersona: ChoreographSendAsPersona; transport: ExperimentBrokerTransport } {
  let seq = 0
  const sendAsPersona: ChoreographSendAsPersona = async (persona, req) => {
    const exchangeId = `ex_${++seq}`
    const headers: Record<string, string> = { ...(req.headers ?? {}) }
    const tok = PERSONA_TOKENS[persona]
    if (tok) headers.authorization = tok
    const url = new URL(req.path, origin)
    if (req.query) for (const [k, v] of Object.entries(req.query)) url.searchParams.set(k, v)
    const response = await fetch(url.toString(), {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body: req.body } : {}),
    })
    const body = await response.text()
    const respHeaders: Record<string, string> = {}
    response.headers.forEach((v, k) => { respHeaders[k] = v })
    let json: unknown
    try { json = JSON.parse(body) } catch { json = undefined }
    return { exchangeId, status: response.status, headers: respHeaders, body, ...(json !== undefined ? { json } : {}) }
  }
  const transport: ExperimentBrokerTransport = {
    sendHttp: (arm: ExperimentArm) => sendAsPersona(arm.principalId ?? 'anon', {
      role: arm.role, origin: arm.origin, method: arm.method, path: arm.path,
      ...(arm.query ? { query: arm.query } : {}), ...(arm.headers ? { headers: arm.headers } : {}),
      ...(arm.body !== undefined ? { body: arm.body } : {}),
    }),
  }
  return { sendAsPersona, transport }
}

test('1: tRPC read-BFLA confirms via auto-choreography (K3 witness + privileged control + anon) and rejects clean twins (0 FP)', async t => {
  const cfg: LoopbackConfig = {
    trpcBflaMode: 'vulnerable', flakyWitnessCalls: 0, incomparableWitness: false,
    gqlReadMode: 'vulnerable', restReadMode: 'vulnerable', nextActionMode: 'vulnerable',
  }
  const app = await startLoopbackApp(cfg)
  t.after(() => app.close())
  const personas = makeStandardPersonas()
  const trpcPath = '/api/trpc/organisation.member.invite.find?input=%7B%22json%22%3A%7B%22orgId%22%3A%22org-a%22%7D%7D'
  const premises: IntraTenantRolePremise[] = [{
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/organisation.member.invite.find',
    file: 'packages/trpc/server/organisation-router/find-invites.ts', line: 18, symbol: 'findInvites',
    guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
  }]
  const witnessCandidates: ExperimentArm[] = [
    { role: 'privileged_control', origin: app.origin, method: 'GET', path: '/api/trpc/organisation.billing.get' },
  ]

  // 1a) Vulnerable tRPC: attacker-only probe -> auto-choreographs K3 witness + priv_control + probe + anon -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_rbac', origin: app.origin, replayCount: 2, autoChoreograph: true,
      hostRolePremises: premises, privilegedWitnessCandidates: witnessCandidates,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: trpcPath, principalId: 'org_a_member' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, true, `expected tRPC BFLA confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'trpc')
    assert.equal(out.adjudicatorPath, 'intra_tenant_rbac_bfla')
    assert.equal(out.autoChoreographed, true)
    assert.equal(out.evidence.k3LatticeWitnessConfirmed, true)
    assert.equal(out.replayVerifiedCount, 2)
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('k3_witness_priv:org_a_owner:')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('k3_witness_low_2:org_a_member:')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('priv_control:org_a_owner:')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('anon_control:anon:')))
  }

  // 1b) Clean twins: enforced 403, redacted response, and public route -> ALL reject (0 FP)!
  for (const mode of ['enforced', 'redacted', 'public'] as const) {
    cfg.trpcBflaMode = mode
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_rbac', origin: app.origin, replayCount: 2, autoChoreograph: true,
      hostRolePremises: premises, privilegedWitnessCandidates: witnessCandidates,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: trpcPath, principalId: 'org_a_member' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, `HARD FAIL: clean twin (${mode}) confirmed!`)
    assert.equal(out.replayVerifiedCount, 0)
  }
})

test('2: K3 Observed Capability-Lattice Witness Discovery orders opaque roles (zero lexical shortcuts) with replay stability & 0 FP', async t => {
  const cfg: LoopbackConfig = {
    trpcBflaMode: 'vulnerable', flakyWitnessCalls: 0, incomparableWitness: false,
    gqlReadMode: 'vulnerable', restReadMode: 'vulnerable', nextActionMode: 'vulnerable',
  }
  const app = await startLoopbackApp(cfg)
  t.after(() => app.close())
  const personas = makeOpaquePersonas()
  const trpcPath = '/api/trpc/organisation.member.invite.find?input=%7B%22json%22%3A%7B%22orgId%22%3A%22org-a%22%7D%7D'
  const opaquePremises: IntraTenantRolePremise[] = [{
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'GET /api/trpc/organisation.member.invite.find',
    file: 'packages/trpc/server/organisation-router/find-invites.ts', line: 18, symbol: 'findInvites',
    guardPattern: 'requireRole("r_priv_9b2c")', requiredRole: 'r_priv_9b2c', scope: 'target',
  }]
  // Candidate 1 = shared 200/200, Candidate 2 = flaky 403->200 (fails stability!), Candidate 3 = stable 200 vs 403x2!
  const witnessCandidates: ExperimentArm[] = [
    { role: 'privileged_control', origin: app.origin, method: 'GET', path: '/api/trpc/organisation.shared.status' },
    { role: 'privileged_control', origin: app.origin, method: 'GET', path: '/api/trpc/organisation.flaky.audit' },
    { role: 'privileged_control', origin: app.origin, method: 'GET', path: '/api/trpc/organisation.billing.get' },
  ]

  // 2a) Opaque roles TP: skips shared + flaky, proves `r_low_7f3a ≺ r_priv_9b2c` via stable billing witness -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_rbac', origin: app.origin, replayCount: 1, autoChoreograph: true,
      hostRolePremises: opaquePremises, privilegedWitnessCandidates: witnessCandidates,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: trpcPath, principalId: 'org_a_contrib' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, true, `expected opaque-role K3 confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.autoChoreographed, true)
    assert.equal(out.evidence.k3LatticeWitnessConfirmed, true)
    // Verify flaky candidate failed stability (200 on low_2) and witness discovery advanced to candidate 3!
    assert.ok(out.choreographedSteps?.some(s => s === 'k3_witness_low_2:org_a_contrib:GET:200'))
    assert.ok(out.choreographedSteps?.some(s => s === 'k3_witness_low_2:org_a_contrib:GET:403'))
  }

  // 2b) Clean twin: no witness proves dominance (incomparable roles) -> REJECTS (0 FP)!
  {
    cfg.incomparableWitness = true
    cfg.flakyWitnessCalls = 0
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_rbac', origin: app.origin, replayCount: 1, autoChoreograph: true,
      hostRolePremises: opaquePremises, privilegedWitnessCandidates: witnessCandidates,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: trpcPath, principalId: 'org_a_contrib' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, 'HARD FAIL: incomparable opaque roles confirmed without valid K3 witness!')
    assert.equal(out.rejectedBy, 'actor_role_not_below_required')
  }

  // 2c) Missing host role premise: K3 witness discovery never fabricates a premise -> REJECTS (`missing_role_restriction_premise`, 0 FP)!
  {
    cfg.incomparableWitness = false
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_rbac', origin: app.origin, replayCount: 1, autoChoreograph: true,
      hostRolePremises: [], privilegedWitnessCandidates: [witnessCandidates[2]!],
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: trpcPath, principalId: 'org_a_contrib' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, 'HARD FAIL: missing hostRolePremise must never confirm!')
    assert.equal(out.rejectedBy, 'missing_role_restriction_premise')
  }
})

test('3: Cross-tenant GraphQL read confirms via victim_anchor & attacker_baseline auto-choreography and rejects clean twin (0 FP)', async t => {
  const cfg: LoopbackConfig = {
    trpcBflaMode: 'vulnerable', flakyWitnessCalls: 0, incomparableWitness: false,
    gqlReadMode: 'vulnerable', restReadMode: 'vulnerable', nextActionMode: 'vulnerable',
  }
  const app = await startLoopbackApp(cfg)
  t.after(() => app.close())
  const personas = makeStandardPersonas()
  const secretQuery = JSON.stringify({
    operationName: 'GetSecretDoc',
    query: 'query GetSecretDoc($id: ID!) { secretDoc(id: $id) { id tenant secret } }',
    variables: { id: 'gql_doc_a_1' },
  })
  const baselineQuery = JSON.stringify({
    operationName: 'GetBaselineDoc',
    query: 'query GetBaselineDoc($id: ID!) { doc(id: $id) { id tenant secret } }',
    variables: { id: BASELINE_VICTIM_ID },
  })
  const listDocsArm: ExperimentArm = {
    role: 'attacker_baseline', origin: app.origin, method: 'POST', path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      operationName: 'ListDocs',
      query: 'query ListDocs { docs { id tenant secret } }',
    }),
  }

  // 3a) Victim-seed canary GraphQL read: attacker-only probe -> auto-choreographs victim_anchor + probe + anon -> CONFIRMS!
  {
    const { sendAsPersona } = makeHttpBroker(app.origin)
    const factLog = new HostFactLog()
    const probeRes = await sendAsPersona('org_b_owner', {
      role: 'probe', origin: app.origin, method: 'POST', path: '/graphql',
      headers: { 'content-type': 'application/json' }, body: secretQuery,
    })
    factLog.recordExchange({
      exchangeId: probeRes.exchangeId, origin: app.origin, method: 'POST', pathAndQuery: '/graphql',
      status: probeRes.status, requestHeaders: { 'content-type': 'application/json' }, rawRequestBody: secretQuery,
      responseHeaders: probeRes.headers ?? {}, rawResponseBody: probeRes.body ?? null,
      actor: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner', arm: 'probe',
    })
    const ledger: HostCanaryMintRecord[] = [{ canary: VICTIM_CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }]
    const out = await adjudicateTranscriptWithChoreography({
      bugClass: 'authz_tenancy', mode: 'read', factLog, personas, terminalExchangeId: probeRes.exchangeId,
      hostMintLedger: ledger, sendAsPersona,
    })
    assert.equal(out.confirmed, true, `expected GraphQL victim_anchor confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'graphql')
    assert.equal(out.autoChoreographed, true)
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('victim_anchor:org_a_owner:')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('anon_control:anon:')))
  }

  // 3b) Baseline-ID GraphQL read (NO pre-seeded canary): auto-choreographs victim collection + tenant-rewritten attacker baseline -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const baselinePersonas = new Map<string, ResolvedPersona>([
      ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner' } as unknown as ResolvedPersona],
      ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
    ])
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      baselineCollectionCandidates: [listDocsArm],
      arms: [{
        role: 'probe', origin: app.origin, method: 'POST', path: '/graphql',
        headers: { 'content-type': 'application/json' }, body: baselineQuery, principalId: 'org_b_owner',
      }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas: baselinePersonas })
    assert.equal(out.confirmed, true, `expected GraphQL baseline confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'graphql')
    assert.equal(out.autoChoreographed, true)
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('victim_baseline_anchor:org_a_owner:')))
    assert.ok(out.choreographedSteps?.some(s => s.startsWith('attacker_baseline:org_b_owner:')))
  }

  // 3c) Tenant-parameterized tRPC cross-tenant baseline read: host rewrites `orgId: org-a -> org-b` for attacker baseline -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const baselinePersonas = new Map<string, ResolvedPersona>([
      ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner' } as unknown as ResolvedPersona],
      ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
    ])
    const trpcListArm: ExperimentArm = {
      role: 'attacker_baseline', origin: app.origin, method: 'GET',
      path: '/api/trpc/document.list?input=%7B%22json%22%3A%7B%22orgId%22%3A%22org-a%22%7D%7D',
    }
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      baselineCollectionCandidates: [trpcListArm],
      arms: [{
        role: 'probe', origin: app.origin, method: 'GET',
        path: `/api/trpc/document.byId?input=${encodeURIComponent(JSON.stringify({ json: { id: BASELINE_VICTIM_ID } }))}`,
        principalId: 'org_b_owner',
      }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas: baselinePersonas })
    assert.equal(out.confirmed, true, `expected tRPC tenant-rewritten baseline confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'trpc')
    assert.equal(out.autoChoreographed, true)
  }

  // 3d) Clean twin GraphQL: guard enforced -> REJECTS (0 FP)!
  {
    cfg.gqlReadMode = 'enforced'
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      baselineCollectionCandidates: [listDocsArm],
      arms: [{
        role: 'probe', origin: app.origin, method: 'POST', path: '/graphql',
        headers: { 'content-type': 'application/json' }, body: baselineQuery, principalId: 'org_b_owner',
      }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, 'HARD FAIL: clean GraphQL twin confirmed!')
  }
})

test('4: Cross-tenant REST read auto-choreographs parent collection victim anchor + attacker baseline & rejects twins (0 FP)', async t => {
  const cfg: LoopbackConfig = {
    trpcBflaMode: 'vulnerable', flakyWitnessCalls: 0, incomparableWitness: false,
    gqlReadMode: 'vulnerable', restReadMode: 'vulnerable', nextActionMode: 'vulnerable',
  }
  const app = await startLoopbackApp(cfg)
  t.after(() => app.close())
  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner' } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
  ])

  // 4a) Vulnerable REST: attacker-only `GET /api/docs/:id` -> derives parent `GET /api/docs` automatically -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 2, autoChoreograph: true,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: `/api/docs/${BASELINE_VICTIM_ID}`, principalId: 'org_b_owner' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, true, `expected REST baseline confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'rest')
    assert.equal(out.autoChoreographed, true)
    assert.equal(out.replayVerifiedCount, 2)
  }

  // 4b) Clean twins: enforced 403 AND shared object in org-b collection -> BOTH reject (0 FP)!
  for (const mode of ['enforced', 'shared'] as const) {
    cfg.restReadMode = mode
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      arms: [{ role: 'probe', origin: app.origin, method: 'GET', path: `/api/docs/${BASELINE_VICTIM_ID}`, principalId: 'org_b_owner' }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, `HARD FAIL: REST clean twin (${mode}) confirmed!`)
  }
})

test('5: Next.js Server Action (`Next-Action`) auto-choreographs victim anchor + anon and rejects clean twin (0 FP)', async t => {
  const cfg: LoopbackConfig = {
    trpcBflaMode: 'vulnerable', flakyWitnessCalls: 0, incomparableWitness: false,
    gqlReadMode: 'vulnerable', restReadMode: 'vulnerable', nextActionMode: 'vulnerable',
  }
  const app = await startLoopbackApp(cfg)
  t.after(() => app.close())
  const personas = makeStandardPersonas()
  const nextHeaders = { 'next-action': NEXT_ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' }
  const nextBody = JSON.stringify(['prj_next_1'])

  // 5a) Vulnerable Next.js Server Action -> CONFIRMS!
  {
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      arms: [{
        role: 'probe', origin: app.origin, method: 'POST', path: '/projects/prj_next_1',
        headers: nextHeaders, body: nextBody, principalId: 'org_b_owner',
      }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, true, `expected Next-Action confirmation, got: ${out.rejectedBy} (${out.reason})`)
    assert.equal(out.transport, 'next-action')
    assert.equal(out.autoChoreographed, true)
  }

  // 5b) Clean twin Next.js Server Action -> REJECTS (0 FP)!
  {
    cfg.nextActionMode = 'enforced'
    const { transport } = makeHttpBroker(app.origin)
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy', origin: app.origin, mode: 'read', replayCount: 1, autoChoreograph: true,
      arms: [{
        role: 'probe', origin: app.origin, method: 'POST', path: '/projects/prj_next_1',
        headers: nextHeaders, body: nextBody, principalId: 'org_b_owner',
      }],
    }
    const out = await executeExperimentPlan({ plan, transport, personas })
    assert.equal(out.confirmed, false, 'HARD FAIL: clean Next-Action twin confirmed!')
  }
})

test('6: KOVO_V11_CONTROL_CHOREOGRAPHY defaults ON (Layer 1 + Layer 2 certified); explicit 0|false|off|no opts out', () => {
  assert.equal(isV11ControlChoreographyEnabled({}), true)
  assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '' }), true)
  for (const v of ['0', 'false', 'off', 'no', ' FALSE ']) assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: v }), false, v)
  assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: '1' }), true)
  assert.equal(isV11ControlChoreographyEnabled({ [KOVO_V11_CONTROL_CHOREOGRAPHY_ENV]: 'true' }), true)
})
