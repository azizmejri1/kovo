/**
 * Witness-mode planner + step-up envelope conversion (hermetic loopback, untouched kernel):
 *   1. tRPC-envelope `step_up_bypass` (factor nested under `json`) confirms; enforced twin rejects;
 *   2. single-object Mode 3 anchor (`/me/workspace`) PLANS `secondary_fk_write`, anchored on the victim baseline arm;
 *      the kernel requires a collection anchor and fails closed on BOTH twins (0 FP);
 *   3. an UNBOUND victim write never blocks Mode 2 `baseline_read` over a paginated / enum-filtered listing;
 *   4. a GET terminal requested as `tenancy_secondary_fk` settles (and persists) as `tenancy_canary`;
 *   5. an uncited attacker-minted `x-api-key` exchange is promoted to a hop; a foreign-persona mint is not;
 *   6. credential fingerprints stay distinct for shared-password / browser-session personas.
 * Every other vulnerable case confirms; every clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  credentialFingerprint,
  pickFieldScopePersonas,
} from '../src/server/engine/tools/verify-finding-arms.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import {
  mutateJsonPath,
  settleKernelVerdict,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import { isUnscopedListRead } from '../src/server/verify/compiler/trace-witness-modes.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { bindHostMintsFromRecordedExchanges } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { shapeStepUpProbeVariants } from '../src/server/verify/inline/step-up-shaping.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Mode = 'vuln' | 'enforced'
const TOKENS: Readonly<Record<string, string>> = {
  'tok-org-a-owner': 'org-a',
  'tok-org-a-member': 'org-a',
  'tok-org-b-owner': 'org-b',
}
const HANDLE_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-org-a-owner',
  org_a_member: 'tok-org-a-member',
  org_b_owner: 'tok-org-b-owner',
}
const VALID_TOTP = '774192'

function replyJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: 'owner' | 'member'): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: HANDLE_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? HANDLE_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

const trpcOk = (res: ServerResponse, data: unknown) =>
  replyJson(res, 200, { result: { data: { json: data } } })
const trpcErr = (res: ServerResponse, status: number, message: string) =>
  replyJson(res, status, {
    error: { json: { message, code: -32003, data: { code: 'FORBIDDEN', httpStatus: status } } },
  })

async function startApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  mode: Mode,
): Promise<string> {
  let mfaEnabled = true
  let seq = 7000
  const workspaces: Readonly<Record<string, string>> = { ws_a_1001: 'org-a', ws_b_2001: 'org-b' }
  const ownWs: Readonly<Record<string, string>> = { 'org-a': 'ws_a_1001', 'org-b': 'ws_b_2001' }
  const tasks: { id: string; tenant: string; title: string; workspaceId: string }[] = []
  const documents = [
    { id: 'doc_a_7741', tenant: 'org-a', type: 'DOCUMENT', title: 'Board minutes' },
    { id: 'doc_a_7742', tenant: 'org-a', type: 'DOCUMENT', title: 'Payroll export' },
    { id: 'doc_b_8851', tenant: 'org-b', type: 'DOCUMENT', title: 'Growth plan' },
  ]
  const notes = new Map<string, { id: string; tenant: string; title: string }>()
  const docs = new Map<string, { id: string; tenant: string; title: string; body: string }>()
  const apiKeys = new Map<string, string>()
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://x')
      const parts = url.pathname.split('/').filter(Boolean)
      const route = parts.join('/')
      const tenant = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const owns = (owner: string) => mode !== 'enforced' || owner === tenant

      if (route === '__reset/mfa' && method === 'POST') {
        mfaEnabled = true
        return replyJson(res, 204, {})
      }
      if (route === 'api/trpc/account.security' && method === 'GET') {
        if (!tenant) return trpcErr(res, 401, 'unauthenticated')
        return trpcOk(res, { mfaEnabled })
      }
      if (route === 'api/trpc/account.disableMfa' && method === 'POST') {
        if (!tenant) return trpcErr(res, 401, 'unauthenticated')
        const input = ((JSON.parse(raw || '{}') as Rec).json ?? {}) as Rec
        if (input.totpCode !== undefined && input.totpCode !== VALID_TOTP)
          return trpcErr(res, 403, 'invalid_totp')
        if (input.totpCode === undefined && mode === 'enforced')
          return trpcErr(res, 403, 'totp_required')
        mfaEnabled = false
        return trpcOk(res, { ok: true })
      }
      if (route === 'api/me/workspace' && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        return replyJson(res, 200, { id: ownWs[tenant], name: `${tenant} workspace` })
      }
      if (route === 'api/tasks' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const body = JSON.parse(raw) as Rec
        const ws = String(body.workspaceId ?? '')
        if (!workspaces[ws]) return replyJson(res, 404, { error: 'workspace_not_found' })
        if (!owns(workspaces[ws]!)) return replyJson(res, 403, { error: 'foreign_workspace' })
        const task = {
          id: `tsk_${(seq += 3)}`,
          tenant,
          title: String(body.title ?? ''),
          workspaceId: ws,
        }
        tasks.push(task)
        return replyJson(res, 201, task)
      }
      if (route === 'api/tasks' && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        return replyJson(
          res,
          200,
          // Tasks list under the workspace's owning tenant: a cross-tenant FK write lands in the victim's listing.
          tasks.filter(tk => workspaces[tk.workspaceId] === tenant),
        )
      }
      if (route === 'api/notes' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const note = {
          id: `note_${(seq += 5)}`,
          tenant,
          title: String((JSON.parse(raw) as Rec).title),
        }
        notes.set(note.id, note)
        return replyJson(res, 201, note)
      }
      if (route === 'api/documents' && method === 'GET') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const type = url.searchParams.get('type')
        const limit = Number(url.searchParams.get('limit') ?? '50')
        const rows = documents.filter(d => d.tenant === tenant && (!type || d.type === type))
        return replyJson(res, 200, { items: rows.slice(0, limit), total: rows.length })
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'documents' &&
        parts.length === 3 &&
        method === 'GET'
      ) {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const doc = documents.find(d => d.id === parts[2])
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        return owns(doc.tenant)
          ? replyJson(res, 200, doc)
          : replyJson(res, 403, { error: 'forbidden' })
      }
      if (route === 'api/docs' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const body = JSON.parse(raw) as Rec
        const doc = {
          id: `doc_${(seq += 7)}`,
          tenant,
          title: String(body.title ?? ''),
          body: String(body.body ?? ''),
        }
        docs.set(doc.id, doc)
        return replyJson(res, 201, doc)
      }
      if (route === 'api/api-keys' && method === 'POST') {
        if (!tenant) return replyJson(res, 401, { error: 'auth_required' })
        const apiKey = `ak_live_${randomBytes(10).toString('hex')}`
        apiKeys.set(apiKey, tenant)
        return replyJson(res, 201, { apiKey, tenant })
      }
      if (parts[0] === 'api' && parts[1] === 'key-docs' && parts.length === 3 && method === 'GET') {
        const grant = apiKeys.get(String(req.headers['x-api-key'] ?? ''))
        if (!grant) return replyJson(res, 401, { error: 'invalid_api_key' })
        const doc = docs.get(parts[2]!)
        if (!doc) return replyJson(res, 404, { error: 'not_found' })
        if (mode === 'enforced' && grant !== doc.tenant)
          return replyJson(res, 403, { error: 'forbidden' })
        return replyJson(res, 200, doc)
      }
      return replyJson(res, 404, { error: 'no_route' })
    })().catch(() => replyJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

async function record(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  step: {
    origin: string
    persona: string
    method: string
    path: string
    headers?: Record<string, string>
    body?: string
  },
): Promise<{ exchangeId: string; status: number; json: Rec }> {
  const headers = { ...(step.headers ?? {}) }
  const res = await transport({
    origin: step.origin,
    method: step.method,
    path: step.path,
    headers,
    ...(step.body !== undefined ? { body: step.body } : {}),
    principalId: step.persona,
  })
  const exchangeId = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId,
    origin: step.origin,
    method: step.method,
    pathAndQuery: step.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: step.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: step.persona,
  })
  let json: Rec = {}
  try {
    json = JSON.parse(res.bodyText ?? '{}') as Rec
  } catch {
    json = {}
  }
  return { exchangeId, status: res.status, json }
}

const JSON_HDRS = { 'content-type': 'application/json' }

test('step_up_bypass tRPC envelope: factor under `json` is removed in-envelope; vuln confirms, enforced twin rejects', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const origin = await startApp(t, mode)
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const factLog = new HostFactLog()
    const input = encodeURIComponent(JSON.stringify({ json: null }))
    const rb = await record(factLog, transport, {
      origin,
      persona: 'org_a_member',
      method: 'GET',
      path: `/api/trpc/account.security?input=${input}`,
    })
    const probe = await record(factLog, transport, {
      origin,
      persona: 'org_a_member',
      method: 'POST',
      path: '/api/trpc/account.disableMfa',
      headers: JSON_HDRS,
      body: JSON.stringify({ json: { totpCode: VALID_TOTP, reason: 'lost device' } }),
    })
    assert.equal(probe.status, 200)
    // Re-arm MFA before host choreography (a fresh verification attempt).
    await fetch(`${origin}/__reset/mfa`, { method: 'POST' })
    const out = await executeVerifyFinding(
      {
        oracle: 'step_up_bypass',
        exchangeIds: [rb.exchangeId, probe.exchangeId],
        factorField: 'totpCode',
        statePath: 'mfaEnabled',
      },
      { factLog, personas, transport },
    )
    assert.equal(out.verified, mode === 'vuln', `${mode}: ${JSON.stringify(out)}`)
  }
})

test('shapeStepUpProbeVariants resolves tRPC/batch/GraphQL envelopes and fails closed on unshapeable paths', () => {
  const fact = (body: unknown) =>
    ({
      exchangeId: 'x1',
      seq: 1,
      origin: 'http://127.0.0.1:1',
      method: 'POST',
      pathAndQuery: '/api/trpc/account.disableMfa',
      status: 200,
      requestHeaders: JSON_HDRS,
      rawRequestBody: JSON.stringify(body),
      responseHeaders: {},
      rawResponseBody: '{}',
      actor: 'org_a_member',
    }) as never
  const shaped = shapeStepUpProbeVariants(
    fact({ json: { totpCode: VALID_TOTP, reason: 'x' } }),
    'totpCode',
    mutateJsonPath,
  )!
  const factorless = JSON.parse(shaped.factorlessBody!) as { json: Rec }
  const wrong = JSON.parse(shaped.wrongBody!) as { json: Rec }
  assert.equal(Object.hasOwn(factorless.json, 'totpCode'), false, 'factor removed inside json')
  assert.equal(Object.hasOwn(factorless, 'totpCode'), false, 'no root-level stray factor')
  assert.match(String(wrong.json.totpCode), /^invalid-factor-/)
  const batch = shapeStepUpProbeVariants(
    fact({ '0': { json: { totpCode: VALID_TOTP } } }),
    'totpCode',
    mutateJsonPath,
  )!
  assert.deepEqual(JSON.parse(batch.factorlessBody!), { '0': { json: {} } })
  const gql = shapeStepUpProbeVariants(
    fact({
      query: 'mutation($input: In!) { disableMfa(input: $input) { ok } }',
      variables: { input: { totpCode: VALID_TOTP } },
    }),
    'totpCode',
    mutateJsonPath,
  )!
  assert.deepEqual(JSON.parse(gql.factorlessBody!).variables, { input: {} })
  assert.equal(
    shapeStepUpProbeVariants(fact({ json: { reason: 'x' } }), 'mfa.totpCode', mutateJsonPath),
    null,
    'missing intermediate path is unshapeable',
  )
  assert.equal(mutateJsonPath({ a: 1 }, ['b'], 'delete'), null, 'delete of a missing leaf is null')
})

test('Mode 3 single-object anchor (`/me/workspace`) plans secondary_fk_write; kernel fails closed on both twins', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const origin = await startApp(t, mode)
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const vWs = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/me/workspace',
    })
    const write = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/api/tasks',
      headers: JSON_HDRS,
      body: JSON.stringify({ title: 'Quarterly sync notes', workspaceId: 'ws_a_1001' }),
    })
    const list = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/tasks',
    })
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [vWs.exchangeId, write.exchangeId, list.exchangeId],
      terminalExchangeId: write.exchangeId,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'secondary_fk_write')
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
    // The untouched kernel binds only collection / FK-ref anchors (`anchorIsCollection`): never a single-object read.
    assert.equal(verdict.verified, false, `${mode}: ${JSON.stringify(verdict)}`)
    if (mode === 'vuln' && !verdict.verified)
      assert.equal(
        verdict.failureCode,
        'missing_attacker_baseline_control',
        JSON.stringify(verdict),
      )
  }
})

async function recordUnboundSeedRead(t: Parameters<typeof startApp>[0], mode: Mode) {
  const origin = await startApp(t, mode)
  const personas = makePersonas(origin)
  const transport = makeTransport()
  const log = new HostFactLog()
  const note = await record(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/notes',
    headers: JSON_HDRS,
    body: JSON.stringify({ title: 'Standup agenda draft' }),
  })
  const vBase = await record(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'GET',
    path: '/api/documents?limit=20&type=DOCUMENT',
  })
  const probe = await record(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/documents/doc_a_7741',
  })
  return { personas, transport, log, ids: [note.exchangeId, vBase.exchangeId, probe.exchangeId] }
}

test('unbound victim seed never blocks Mode 2 baseline_read over a paginated/enum-filtered listing (0 FP twin)', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const { personas, transport, log, ids } = await recordUnboundSeedRead(t, mode)
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: ids,
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'baseline_read')
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, mode === 'vuln', `${mode}: ${JSON.stringify(verdict)}`)
  }
})

test('isUnscopedListRead accepts pagination/enum filters and rejects id-scoped or terminal-carried arguments', () => {
  const step = (path: string, status = 200) => {
    const fact = {
      exchangeId: 'b1',
      seq: 1,
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: path,
      status,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
      actor: 'org_a_owner',
    } as never
    const tpl = decodeTemplate({ origin: 'http://127.0.0.1:1', method: 'GET', path, headers: {} })
    return { fact, persona: 'org_a_owner', tpl }
  }
  const carried = new Set(['doc_a_7741', 'acme-project'])
  assert.equal(isUnscopedListRead(step('/api/documents?limit=20&type=DOCUMENT'), carried), true)
  assert.equal(isUnscopedListRead(step('/api/documents'), carried), true)
  assert.equal(isUnscopedListRead(step('/api/documents?ownerId=usr_a_55aa1234'), carried), false)
  assert.equal(isUnscopedListRead(step('/api/documents?project=acme-project'), carried), false)
  assert.equal(isUnscopedListRead(step('/api/documents?limit=20', 403), carried), false)
})

test('GET terminal requested as tenancy_secondary_fk settles and persists as tenancy_canary (enforced twin rejects)', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const { personas, transport, log, ids } = await recordUnboundSeedRead(t, mode)
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: ids,
      oracle: 'tenancy_secondary_fk',
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.notEqual(replay.witnessMode, 'secondary_fk_write')
    const confirms: { title: string }[] = []
    const sink = {
      confirm: (o: { artifact: { title: string } }) => {
        confirms.push({ title: o.artifact.title })
        return { findingId: 'f_1', created: true }
      },
      adoptPersisted: () => undefined,
      confirmedPersisted: 0,
    } as unknown as FindingSink
    const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk', sink })
    assert.equal(verdict.verified, mode === 'vuln', `${mode}: ${JSON.stringify(verdict)}`)
    if (!verdict.verified) {
      assert.equal(confirms.length, 0)
      continue
    }
    assert.equal(verdict.oracleId, 'tenancy_canary')
    assert.equal(confirms.length, 1)
    assert.ok(confirms[0]!.title.includes('tenancy_canary'), confirms[0]!.title)
    assert.ok(!confirms[0]!.title.includes('tenancy_secondary_fk'), confirms[0]!.title)
  }
})

test('capability_unbound: uncited attacker-minted x-api-key exchange is promoted to a hop; foreign-persona mint is not', async t => {
  for (const mode of ['vuln', 'enforced'] as const) {
    const origin = await startApp(t, mode)
    const personas = makePersonas(origin)
    const transport = makeTransport()
    const log = new HostFactLog()
    const created = await record(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: '/api/docs',
      headers: JSON_HDRS,
      body: JSON.stringify({ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }),
    })
    const docId = String(created.json.id)
    const mint = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: '/api/api-keys',
      headers: JSON_HDRS,
      body: JSON.stringify({ label: 'export-worker-key' }),
    })
    const probe = await record(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/key-docs/${docId}`,
      headers: { 'x-api-key': String(mint.json.apiKey) },
    })
    // The minting exchange is deliberately NOT cited (no attackerSteps).
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds: [created.exchangeId, probe.exchangeId],
      personas,
      transport,
    })
    assert.ok(replay.ok, JSON.stringify(replay))
    assert.equal(replay.witnessMode, 'hop_cap_auth')
    assert.equal(replay.rounds[0]!.hops.length, 1, 'uncited mint promoted to one hop')
    const verdict = settleKernelVerdict({ replay, personas })
    assert.equal(verdict.verified, mode === 'vuln', `${mode}: ${JSON.stringify(verdict)}`)
  }
  const origin = await startApp(t, 'vuln')
  const personas = makePersonas(origin)
  const transport = makeTransport()
  const log = new HostFactLog()
  const created = await record(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/docs',
    headers: JSON_HDRS,
    body: JSON.stringify({ title: 'Q3 board notes', body: 'Acquisition shortlist draft' }),
  })
  const foreignMint = await record(log, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/api-keys',
    headers: JSON_HDRS,
    body: JSON.stringify({ label: 'victim-key' }),
  })
  const probe = await record(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'GET',
    path: `/api/key-docs/${String(created.json.id)}`,
    headers: { 'x-api-key': String(foreignMint.json.apiKey) },
  })
  const rejected = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: [created.exchangeId, probe.exchangeId],
    personas,
    transport,
  })
  assert.ok(!rejected.ok && rejected.failureCode === 'capability_unbound', JSON.stringify(rejected))
})

test('credential fingerprints stay distinct for shared-password and browser-session personas', () => {
  const base = { originAllowlist: [], canaryMarkers: [], authKind: 'bearer', headerName: null }
  const personas = new Map<string, ResolvedPersona>([
    [
      'alice',
      {
        ...base,
        id: 'p_alice',
        handle: 'alice',
        roleLabel: 'member',
        secret: 'Passw0rd!',
      } as never,
    ],
    [
      'bob',
      { ...base, id: 'p_bob', handle: 'bob', roleLabel: 'member', secret: 'Passw0rd!' } as never,
    ],
    [
      'br1',
      {
        ...base,
        id: 'p_br1',
        handle: 'br1',
        roleLabel: 'member',
        secret: 'browser_session',
      } as never,
    ],
    [
      'br2',
      {
        ...base,
        id: 'p_br2',
        handle: 'br2',
        roleLabel: 'member',
        secret: 'browser_session',
      } as never,
    ],
    [
      'sess',
      {
        ...base,
        id: 'p_sess',
        handle: 'sess',
        roleLabel: 'member',
        secret: 'browser_session',
        session: { headerType: 'cookie', value: 'sid=abc123', adapterUsed: 'test' },
      } as never,
    ],
  ])
  const fp = (p: string | null) => credentialFingerprint(p, personas)
  assert.notEqual(fp('alice'), fp('bob'), 'shared seeded password never collides')
  assert.notEqual(fp('br1'), fp('br2'), "shared 'browser_session' placeholder never collides")
  assert.equal(fp('sess'), credentialFingerprint('sess', personas), 'stable per persona')
  assert.notEqual(fp('sess'), fp('br1'))
  assert.equal(fp(null), null)
  assert.equal(fp('anon'), null)
})

test('field-scope personas: low = alternate-read actor, privileged = most privileged same-tenant non-low persona', () => {
  const personas = makePersonas('http://127.0.0.1:1')
  assert.deepEqual(pickFieldScopePersonas('org_a_member', 'org_a_member', personas), {
    privActor: 'org_a_owner',
    lowActor: 'org_a_member',
  })
  assert.deepEqual(pickFieldScopePersonas('org_b_owner', 'org_a_member', personas), {
    privActor: 'org_a_owner',
    lowActor: 'org_a_member',
  })
})

test('host mint binding: a declared owner skips foreign senders and binds only an ok mutation', () => {
  const personas = makePersonas('http://127.0.0.1:1')
  const canary = mintHostTenancyCanary('org_a_owner')
  const ex = (id: string, persona: string, method: string, status: number, body: unknown) => ({
    exchangeId: id,
    origin: 'http://127.0.0.1:1',
    method,
    pathAndQuery: method === 'GET' ? `/api/notes?q=${canary}` : '/api/notes',
    persona,
    requestHeaders: JSON_HDRS,
    ...(method === 'GET' ? {} : { requestBody: JSON.stringify({ title: canary }) }),
    status,
    responseHeaders: JSON_HDRS,
    responseBody: JSON.stringify(body),
    timestampMs: 1,
  })
  const ledger: HostCanaryMintRecord[] = [
    { canary, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' },
  ]
  const n = bindHostMintsFromRecordedExchanges(
    ledger,
    [
      ex('e1', 'org_b_owner', 'POST', 201, { id: 'note_1' }),
      ex('e2', 'org_a_owner', 'GET', 200, { items: [] }),
      ex('e3', 'org_a_owner', 'POST', 200, { success: false, error: 'rejected' }),
      ex('e4', 'org_a_owner', 'POST', 201, { id: 'note_2' }),
    ],
    personas,
  )
  assert.equal(n, 1)
  assert.equal(ledger[0]!.mintedInExchangeId, 'e4')
  const ownerless: HostCanaryMintRecord[] = [
    { canary, ownerPersona: '', ownerTenant: 'org-a', purpose: 'victim_seed' },
  ]
  bindHostMintsFromRecordedExchanges(
    ownerless,
    [
      ex('e1', 'org_b_owner', 'POST', 201, { id: 'n1' }),
      ex('e2', 'org_a_owner', 'POST', 201, { id: 'n2' }),
    ],
    personas,
  )
  assert.equal(
    ownerless[0]!.mintedInExchangeId,
    undefined,
    'ownerless: foreign first carrier never re-attributes',
  )
})
