/**
 * Council #26 Wave 0 stream `c26-w0-priv-stepup-captured-diff` regression suite (hermetic, <5s):
 *   1. `sendPrivilegedControl`: `personaCreds` / `stepCreds` dispatch for header-paired personas,
 *      sibling entity isolation via `RunEntityFactory` (up-front & on 409/422 collision) with
 *      `priv_control.sibling_entity_minted`, and fail-closed `plan.mode === 'delete'`.
 *   2. Polyglot Flight array (`[{...}]`) & SuperJSON (`{ json, meta: { values } }`) `step-up-shaping.ts`
 *      plus per-arm upstream single-use token re-minting in `verifyStepUpClaim` (structurally auto-detected
 *      upstream mint hop) with `step_up.polyglot_mint_arms_executed` and clean-twin `0` FP.
 *   3. `{ captureId, slot }` auto-base custody in `handleProveDifferential` / `handleProveInjection`
 *      (resolving `host.capturedTemplate` OR `host.transcript`, preserving cookies/CSRF/content-type/siblings,
 *      stamping `HostMintedBooleanPairChallenge`, emitting `differential.captured_slot_host_pair_proved`, `0` FP)
 *      plus `swarm-module-signals.ts` kickoff hint preference.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE,
  QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE,
} from '../src/server/engine/swarm-module-signals.ts'
import {
  STEP_UP_POLYGLOT_MINT_ARMS_COUNTER,
  verifyHostClaim,
} from '../src/server/engine/tools/verify-finding-host-claim.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { parseBooleanPredicate } from '../src/server/proof-kernel/boolean-differential.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import {
  handleProveDifferential,
  handleProveInjection,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from '../src/server/verify-prove-handlers.ts'
import {
  mutateJsonPath,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import { createKindIdRegistry } from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import type { TracePlan, TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  personaCreds,
  PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER,
  PRIV_CONTROL_SIBLING_MINTED_COUNTER,
  sendPrivilegedControl,
} from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import { compileWith, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import {
  resolveEnvelopePath,
  shapeStepUpProbeVariants,
} from '../src/server/verify/inline/step-up-shaping.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { CAPTURED_SLOT_HOST_PAIR_COUNTER } from '../src/server/verify/inline/verify-prove-handlers-captured.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Ctx = { after: (fn: () => void | Promise<void>) => void }

function reply(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  for (const [k, v] of Object.entries(extraHeaders ?? {})) res.setHeader(k, v)
  res.end(typeof body === 'string' ? body : JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

async function listen(
  t: Ctx,
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
): Promise<string> {
  const server = createServer((req, res) => {
    void handler(req, res).catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: string, secret: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: handle,
      tenantRef: 'tenant-1',
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['t_hi', mk('t_hi', 'owner', 'tok-hi')],
    ['t_lo', mk('t_lo', 'member', 'tok-lo')],
  ])
}

function makeHttpTransport(tokens: Readonly<Record<string, string>>): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? tokens[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `ex_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

// ===== 1. sendPrivilegedControl: stepCreds + sibling fixture minting + delete fail-closed =====

test('sendPrivilegedControl attaches personaCreds on header-paired RBAC controls (vulnerable confirms, clean twin 0 FP)', async t => {
  const runCase = async (mode: 'vulnerable' | 'enforced') => {
    let keySeq = 100
    const validKeys = new Map<string, string>()
    const setting = { id: 'cfg_1', label: 'Initial value' }
    const origin = await listen(t, async (req, res) => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!
      const tok = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      if (tok !== 'tok-hi' && tok !== 'tok-lo') return reply(res, 401, { error: 'unauth' })
      if (route === '/api/session-key' && method === 'POST') {
        const key = `skey_${tok}_${++keySeq}_abcdef`
        validKeys.set(tok, key)
        return reply(res, 200, { apiKey: key })
      }
      const headerKey = String(req.headers['x-api-key'] ?? '')
      if (route === '/api/settings/cfg_1' && method === 'GET') {
        if (headerKey !== validKeys.get(tok)) return reply(res, 403, { error: 'missing_key' })
        return reply(res, 200, setting)
      }
      if (route === '/api/settings/cfg_1' && method === 'PATCH') {
        if (headerKey !== validKeys.get(tok)) return reply(res, 403, { error: 'missing_key' })
        if (mode === 'enforced' && tok !== 'tok-hi') return reply(res, 403, { error: 'forbidden' })
        const body = JSON.parse(await readBody(req)) as Rec
        setting.label = String(body.label ?? setting.label)
        return reply(res, 200, setting)
      }
      return reply(res, 404, { error: 'not_found' })
    })

    const transport = makeHttpTransport({ t_hi: 'tok-hi', t_lo: 'tok-lo' })
    const log = new HostFactLog()
    const rec = async (
      persona: string,
      method: string,
      path: string,
      headers: Record<string, string>,
      body?: unknown,
    ) => {
      const raw = body === undefined ? undefined : JSON.stringify(body)
      const h = raw ? { 'content-type': 'application/json', ...headers } : headers
      const res = await transport({
        origin,
        method,
        path,
        headers: h,
        ...(raw ? { body: raw } : {}),
        principalId: persona,
      })
      const id = `src_${log.size + 1}`
      log.recordExchange({
        exchangeId: id,
        origin,
        method,
        pathAndQuery: path,
        status: res.status,
        requestHeaders: h,
        rawRequestBody: raw ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor: persona,
      })
      return { id, json: JSON.parse(res.bodyText || '{}') as Rec }
    }

    const hiMint = await rec('t_hi', 'POST', '/api/session-key', {})
    const hiKey = String(hiMint.json.apiKey)
    const loMint = await rec('t_lo', 'POST', '/api/session-key', {})
    const loKey = String(loMint.json.apiKey)
    const hiWrite = await rec(
      't_hi',
      'PATCH',
      '/api/settings/cfg_1',
      { 'x-api-key': hiKey },
      { label: 'Owner edit' },
    )
    const hiRead = await rec('t_hi', 'GET', '/api/settings/cfg_1', { 'x-api-key': hiKey })
    const loWrite = await rec(
      't_lo',
      'PATCH',
      '/api/settings/cfg_1',
      { 'x-api-key': loKey },
      { label: 'Member edit' },
    )

    const out = await executeVerifyFinding(
      {
        exchangeIds: [hiWrite.id, hiRead.id, loWrite.id],
        terminalExchangeId: loWrite.id,
        oracle: 'intra_tenant_rbac_bfla',
      },
      {
        factLog: log,
        personas: makePersonas(origin),
        transport,
        hostRolePremises: [
          {
            kind: 'whitebox_guard',
            hostVerified: true,
            operationKey: 'PATCH /api/settings/:id',
            file: 'src/routes/settings.ts',
            line: 12,
            symbol: 'patchSetting',
            guardPattern: 'requireRole(owner)',
            requiredRole: 'owner',
            scope: 'target',
          },
        ],
      },
    )
    return out
  }

  const vuln = await runCase('vulnerable')
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  const clean = await runCase('enforced')
  assert.equal(clean.verified, false, JSON.stringify(clean))
  assert.equal(clean.rejectedBy, 'kernel:intra_tenant_rbac_bfla')
})

test('sendPrivilegedControl isolates non-delete one-shot REST mutations via RunEntityFactory sibling entity (0 FP) and keeps delete fail-closed', async t => {
  const runApproval = async (mode: 'vulnerable' | 'enforced') => {
    let seq = 10
    const approvals = new Map<string, { id: string; status: string; note: string }>()
    const origin = await listen(t, async (req, res) => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!
      const tok = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      if (tok !== 'tok-hi' && tok !== 'tok-lo') return reply(res, 401, { error: 'unauth' })
      if (route === '/api/approvals' && method === 'POST') {
        const body = JSON.parse(await readBody(req)) as Rec
        const id = `apr_${++seq}`
        const row = { id, status: 'pending', note: String(body.note ?? 'init') }
        approvals.set(id, row)
        return reply(res, 201, row)
      }
      if (route.startsWith('/api/approvals/') && method === 'GET') {
        const id = route.slice('/api/approvals/'.length)
        const row = approvals.get(id)
        return row ? reply(res, 200, row) : reply(res, 404, { error: 'not_found' })
      }
      if (route === '/api/approvals/approve' && method === 'POST') {
        if (mode === 'enforced' && tok !== 'tok-hi') return reply(res, 403, { error: 'forbidden' })
        const body = JSON.parse(await readBody(req)) as Rec
        const row = approvals.get(String(body.approvalId ?? ''))
        if (!row) return reply(res, 404, { error: 'not_found' })
        if (row.status === 'approved') return reply(res, 409, { error: 'already_approved' })
        row.status = 'approved'
        row.note = String(body.note ?? row.note)
        return reply(res, 200, row)
      }
      return reply(res, 404, { error: 'no_route' })
    })

    const transport = makeHttpTransport({ t_hi: 'tok-hi', t_lo: 'tok-lo' })
    const entityFactory: WitnessEntityFactoryPort = {
      async mintAndBind(persona, kind, purpose, _planId, opts) {
        if (kind !== 'approval' && kind !== 'approvals')
          return { ok: false, reasonCode: 'no_recipe' }
        const canary = opts.mintCanary(persona, purpose)
        const res = await opts.transport({
          origin,
          method: 'POST',
          path: '/api/approvals',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ note: canary }),
          principalId: persona,
        })
        if (res.status < 200 || res.status >= 300)
          return { ok: false, reasonCode: 'create_failed', status: res.status }
        const json = JSON.parse(res.bodyText || '{}') as Rec
        return {
          ok: true,
          handle: { entityId: String(json.id), canary, createExchangeId: res.exchangeId },
        }
      },
    }

    const log = new HostFactLog()
    const rec = async (persona: string, method: string, path: string, body?: unknown) => {
      const raw = body === undefined ? undefined : JSON.stringify(body)
      const h: Record<string, string> = raw ? { 'content-type': 'application/json' } : {}
      const res = await transport({
        origin,
        method,
        path,
        headers: h,
        ...(raw ? { body: raw } : {}),
        principalId: persona,
      })
      const id = `src_${log.size + 1}`
      log.recordExchange({
        exchangeId: id,
        origin,
        method,
        pathAndQuery: path,
        status: res.status,
        requestHeaders: h,
        rawRequestBody: raw ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor: persona,
      })
      return { id, json: JSON.parse(res.bodyText || '{}') as Rec }
    }

    const created = await rec('t_hi', 'POST', '/api/approvals', { note: 'Seed approval item' })
    const aprId = String(created.json.id)
    const readApr = await rec('t_hi', 'GET', `/api/approvals/${aprId}`)
    const loApprove = await rec('t_lo', 'POST', '/api/approvals/approve', {
      approvalId: aprId,
      note: 'Member approved item',
    })
    const counters: VerifyTelemetryCounterEvent[] = []
    const out = await executeVerifyFinding(
      {
        exchangeIds: [created.id, readApr.id, loApprove.id],
        terminalExchangeId: loApprove.id,
        oracle: 'intra_tenant_rbac_bfla',
      },
      {
        factLog: log,
        personas: makePersonas(origin),
        transport,
        entityFactory,
        privilegedPersona: 't_hi',
        emit: ev => {
          if (ev.type === 'swarm.verify_finding.telemetry_counter') counters.push(ev)
        },
        hostRolePremises: [
          {
            kind: 'whitebox_guard',
            hostVerified: true,
            operationKey: 'POST /api/approvals/approve',
            file: 'src/routes/approvals.ts',
            line: 22,
            symbol: 'approveItem',
            guardPattern: 'requireRole(owner)',
            requiredRole: 'owner',
            scope: 'target',
          },
        ],
      },
    )
    return { out, counters }
  }

  const vuln = await runApproval('vulnerable')
  assert.equal(vuln.out.verified, true, JSON.stringify(vuln.out))
  assert.ok(
    vuln.counters.some(c => c.counter === PRIV_CONTROL_SIBLING_MINTED_COUNTER),
    `expected ${PRIV_CONTROL_SIBLING_MINTED_COUNTER} counter`,
  )
  const clean = await runApproval('enforced')
  assert.equal(clean.out.verified, false, JSON.stringify(clean.out))
  assert.equal(clean.out.rejectedBy, 'kernel:intra_tenant_rbac_bfla')

  // Collision-triggered sibling mint on path-addressed 409 conflict + delete stays fail-closed even with factory.
  let ticketSeq = 1
  const claimed = new Set<string>(['tkt_1'])
  const origin2 = await listen(t, async (req, res) => {
    const method = (req.method ?? 'GET').toUpperCase()
    const route = (req.url ?? '/').split('?')[0]!
    if (route === '/api/tickets' && method === 'POST') {
      const id = `tkt_${++ticketSeq}`
      return reply(res, 201, { id })
    }
    const m = /^\/api\/tickets\/([^/]+)\/claim$/.exec(route)
    if (m && method === 'POST') {
      if (claimed.has(m[1]!)) return reply(res, 409, { error: 'already_claimed' })
      claimed.add(m[1]!)
      return reply(res, 200, { id: m[1], claimed: true })
    }
    return reply(res, 404, { error: 'no_route' })
  })
  const transport2 = makeHttpTransport({ t_hi: 'tok-hi', t_lo: 'tok-lo' })
  const factory2: WitnessEntityFactoryPort = {
    async mintAndBind(persona, kind, purpose, _planId, opts) {
      if (kind !== 'ticket' && kind !== 'tickets') return { ok: false, reasonCode: 'no_recipe' }
      const canary = opts.mintCanary(persona, purpose)
      const res = await opts.transport({
        origin: origin2,
        method: 'POST',
        path: '/api/tickets',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ title: canary }),
        principalId: persona,
      })
      const json = JSON.parse(res.bodyText || '{}') as Rec
      return {
        ok: true,
        handle: { entityId: String(json.id), canary, createExchangeId: res.exchangeId },
      }
    },
  }
  const srcLog2 = new HostFactLog()
  const fact2 = srcLog2.recordExchange({
    exchangeId: 'src_claim_1',
    origin: origin2,
    method: 'POST',
    pathAndQuery: '/api/tickets/tkt_1/claim',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({}),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'tkt_1', claimed: true }),
    actor: 't_lo',
  })
  const tpl2 = decodeTemplate({
    origin: origin2,
    method: 'POST',
    path: '/api/tickets/tkt_1/claim',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  })
  const step2: TraceStep = { fact: fact2, persona: 't_lo', tpl: tpl2 }
  const plan2: TracePlan = {
    terminal: step2,
    hops: [],
    prelude: [],
    readback: null,
    victimPersona: 't_hi',
    privilegedPersona: 't_hi',
    anonKeepsMutation: false,
    mode: 'write',
    witnessMode: 'rbac_setup_free',
    baselineRead: null,
    secondaryFk: null,
    hopCredentialBindings: [],
    seedSlots: new Map(),
    anchor: null,
    factorySeed: null,
    auxCredMints: [],
    stepCredBindings: new Map(),
  }
  const counters2: VerifyTelemetryCounterEvent[] = []
  const ctx2: RoundCtx = {
    input: {
      sourceLog: srcLog2,
      exchangeIds: [fact2.exchangeId],
      personas: makePersonas(origin2),
      transport: transport2,
      entityFactory: factory2,
      oracle: 'intra_tenant_rbac_bfla',
      emitTelemetryCounter: ev => counters2.push(ev),
    },
    log: new HostFactLog(),
    idMap: new Map(),
    idPaths: new Map(),
    ambiguous: new Map(),
    pinned: new Set(),
    kindIds: createKindIdRegistry(),
    caps: new Map(),
    sealedHopCreds: new Map(),
    recovery: { seedOverrides: new Map(), uniqueSlots: new Map() },
  }
  const compiled2 = compileWith(tpl2, [])
  const sibRes = await sendPrivilegedControl({
    ctx: ctx2,
    plan: plan2,
    persona: 't_hi',
    control: compiled2,
    probe: compiled2,
    upfrontControlBindings: [],
    salt: { step: step2, idBindings: [], mutationBindings: [], canary: null, nonce: 'a1b2c3d4' },
  })
  // RBAC non-delete collision never mints a twin (the kernel reads back the terminal's own target): fail closed.
  assert.ok(
    'ok' in sibRes && sibRes.failureCode === 'privileged_control_rejected',
    JSON.stringify(sibRes),
  )
  assert.ok(
    !ctx2.log
      .orderedExchanges()
      .some(f => f.method === 'POST' && f.pathAndQuery === '/api/tickets'),
    'no sibling create exchange on an RBAC collision',
  )
  assert.ok(!counters2.some(c => c.counter === PRIV_CONTROL_SIBLING_MINTED_COUNTER))

  // A failing factory is never consulted on an RBAC non-delete collision: still fail closed.
  const failCounters: VerifyTelemetryCounterEvent[] = []
  const failingFactory: WitnessEntityFactoryPort = {
    async mintAndBind() {
      return { ok: false, reasonCode: 'create_failed', status: 500 }
    },
  }
  const failRes = await sendPrivilegedControl({
    ctx: {
      ...ctx2,
      log: new HostFactLog(),
      input: {
        ...ctx2.input,
        entityFactory: failingFactory,
        emitTelemetryCounter: ev => failCounters.push(ev),
      },
    },
    plan: plan2,
    persona: 't_hi',
    control: compiled2,
    probe: compiled2,
    upfrontControlBindings: [],
    salt: { step: step2, idBindings: [], mutationBindings: [], canary: null, nonce: 'b2c3d4e5' },
  })
  assert.ok(
    'ok' in failRes && failRes.failureCode === 'privileged_control_rejected',
    JSON.stringify(failRes),
  )
  // RBAC collision never reaches the factory (reasonCode surfacing: `rpc-priv-control-twin-choreo.test.ts`).
  assert.ok(
    !failCounters.some(c => c.counter.includes(PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER)),
    JSON.stringify(failCounters),
  )
  assert.ok(!failCounters.some(c => c.counter === PRIV_CONTROL_SIBLING_MINTED_COUNTER))

  // `plan.mode === 'delete'` remains strictly fail-closed even when `entityFactory` is available.
  const delCounters: VerifyTelemetryCounterEvent[] = []
  const delPlan: TracePlan = { ...plan2, mode: 'delete' }
  const delRes = await sendPrivilegedControl({
    ctx: { ...ctx2, input: { ...ctx2.input, emitTelemetryCounter: ev => delCounters.push(ev) } },
    plan: delPlan,
    persona: 't_hi',
    control: compiled2,
    probe: compiled2,
    upfrontControlBindings: [],
    salt: { step: step2, idBindings: [], mutationBindings: [], canary: null, nonce: 'a1b2c3d4' },
  })
  assert.ok(
    'ok' in delRes && delRes.ok === false && delRes.failureCode === 'privileged_control_rejected',
  )
  assert.ok(
    delCounters.some(
      c => c.counter === 'verify.witness_replay.priv_control_delete_consumes_target',
    ),
  )
  assert.ok(!delCounters.some(c => c.counter === PRIV_CONTROL_SIBLING_MINTED_COUNTER))
  assert.deepEqual(personaCreds(plan2, 't_hi'), [])
})

// ===== 2. Polyglot Flight/SuperJSON step-up shaping + per-arm upstream token re-minting =====

test('step-up-shaping traverses array-rooted RSC Flight and SuperJSON envelopes and prunes meta.values', () => {
  const flightFact = new HostFactLog().recordExchange({
    exchangeId: 'fl_1',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/settings',
    status: 200,
    requestHeaders: {
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': 'act_mfa_disable',
    },
    rawRequestBody: JSON.stringify([{ totpCode: '654321', action: 'disable' }]),
    responseHeaders: { 'content-type': 'text/x-component' },
    rawResponseBody: '0:{"ok":true}',
    actor: 't_lo',
  })
  const flVariants = shapeStepUpProbeVariants(flightFact, 'totpCode', mutateJsonPath)
  assert.ok(flVariants, 'array-rooted RSC Flight payload shaped')
  const flWrong = JSON.parse(flVariants.wrongBody!) as Rec[]
  const flLess = JSON.parse(flVariants.factorlessBody!) as Rec[]
  const flUnauth = JSON.parse(flVariants.unauthBody!) as Rec[]
  assert.match(String(flWrong[0]!.totpCode), /^invalid-factor-/)
  assert.equal(Object.hasOwn(flLess[0]!, 'totpCode'), false)
  assert.equal(flLess[0]!.action, 'disable')
  assert.match(String(flUnauth[0]!.totpCode), /^\d{6}$/)
  assert.equal(flVariants.wrongHeaders['next-action'], 'act_mfa_disable')
  assert.equal(flVariants.wrongHeaders['content-type'], 'text/plain;charset=UTF-8')

  const sjBody = {
    json: { totpCode: null, createdAt: '2026-01-01T00:00:00.000Z', confirm: true },
    meta: { values: { totpCode: ['undefined'], createdAt: ['Date'] } },
  }
  assert.deepEqual(resolveEnvelopePath(sjBody, ['totpCode']), {
    path: ['json', 'totpCode'],
    present: true,
  })
  const sjFact = new HostFactLog().recordExchange({
    exchangeId: 'sj_1',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/trpc/mfa.disable',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(sjBody),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ result: { data: { json: { ok: true } } } }),
    actor: 't_lo',
  })
  const sjVariants = shapeStepUpProbeVariants(sjFact, 'totpCode', mutateJsonPath)
  assert.ok(sjVariants, 'SuperJSON payload shaped')
  for (const raw of [sjVariants.wrongBody!, sjVariants.factorlessBody!, sjVariants.unauthBody!]) {
    const parsed = JSON.parse(raw) as { json: Rec; meta?: { values?: Rec } }
    assert.equal(
      Object.hasOwn(parsed.meta?.values ?? {}, 'totpCode'),
      false,
      'meta.values.totpCode pruned',
    )
    assert.deepEqual(parsed.meta?.values?.createdAt, ['Date'], 'unrelated meta.values preserved')
  }
  const soleMetaFact = new HostFactLog().recordExchange({
    exchangeId: 'sj_2',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/trpc/mfa.disable',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({
      json: { totpCode: '123456' },
      meta: { values: { totpCode: ['BigInt'] } },
    }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{}',
    actor: 't_lo',
  })
  const soleVariants = shapeStepUpProbeVariants(soleMetaFact, 'totpCode', mutateJsonPath)
  assert.ok(soleVariants)
  assert.equal(Object.hasOwn(JSON.parse(soleVariants.factorlessBody!) as Rec, 'meta'), false)
})

test('verifyStepUpClaim re-mints single-use upstream tokens per arm (auto-detected upstream mint, SuperJSON & Flight, 0 FP)', async t => {
  const runStepUp = async (opts: {
    readonly mode: 'vulnerable' | 'enforced'
    readonly wire: 'superjson' | 'flight'
  }) => {
    let mfaEnabled = true
    let tokSeq = 1
    let mintCalls = 0
    const activeTokens = new Set<string>()
    const origin = await listen(t, async (req, res) => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!
      const auth = req.headers.authorization ?? ''
      if (route === '/api/mfa/status' && method === 'GET') {
        if (auth !== 'Bearer tok-lo') return reply(res, 401, { error: 'unauth' })
        return reply(res, 200, { mfaEnabled })
      }
      if (route === '/api/step-up/mint' && method === 'POST') {
        if (auth !== 'Bearer tok-lo') return reply(res, 401, { error: 'unauth' })
        mintCalls += 1
        const token = `once_tok_${++tokSeq}_9f8e7d6c`
        activeTokens.add(token)
        return reply(res, 200, { challengeToken: token })
      }
      if (
        (opts.wire === 'superjson' && route === '/api/trpc/mfa.disable') ||
        (opts.wire === 'flight' &&
          route === '/settings' &&
          req.headers['next-action'] === 'act_disable_mfa')
      ) {
        if (auth !== 'Bearer tok-lo') return reply(res, 401, { error: 'unauth' })
        const raw = await readBody(req)
        const parsed = JSON.parse(raw) as unknown
        let payload: Rec
        if (opts.wire === 'superjson') {
          const env = parsed as { json: Rec; meta?: { values?: Rec } }
          if (env.meta?.values?.totpCode) return reply(res, 400, { error: 'stale_superjson_meta' })
          payload = env.json
        } else {
          payload = (parsed as Rec[])[0]!
        }
        const tok = String(payload.challengeToken ?? '')
        if (!activeTokens.has(tok)) return reply(res, 409, { error: 'token_consumed_or_missing' })
        activeTokens.delete(tok)
        const hasFactor = Object.hasOwn(payload, 'totpCode') && payload.totpCode !== undefined
        if (hasFactor && payload.totpCode !== '654321')
          return reply(res, 403, { error: 'bad_factor' })
        if (!hasFactor && opts.mode === 'enforced')
          return reply(res, 403, { error: 'factor_required' })
        mfaEnabled = false
        return reply(res, 200, { ok: true })
      }
      return reply(res, 404, { error: 'no_route' })
    })

    const transport = makeHttpTransport({ t_hi: 'tok-hi', t_lo: 'tok-lo' })
    const log = new HostFactLog()
    const sendRec = async (
      method: string,
      path: string,
      headers: Record<string, string>,
      body?: string,
    ) => {
      const res = await transport({
        origin,
        method,
        path,
        headers,
        ...(body !== undefined ? { body } : {}),
        principalId: 't_lo',
      })
      const id = `src_${log.size + 1}`
      log.recordExchange({
        exchangeId: id,
        origin,
        method,
        pathAndQuery: path,
        status: res.status,
        requestHeaders: headers,
        rawRequestBody: body ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor: 't_lo',
      })
      return { id, json: JSON.parse(res.bodyText || '{}') as Rec }
    }

    const rb = await sendRec('GET', '/api/mfa/status', {})
    const mint = await sendRec(
      'POST',
      '/api/step-up/mint',
      { 'content-type': 'application/json' },
      '{}',
    )
    const tok0 = String(mint.json.challengeToken)
    const probe =
      opts.wire === 'superjson'
        ? await sendRec(
            'POST',
            '/api/trpc/mfa.disable',
            { 'content-type': 'application/json' },
            JSON.stringify({
              json: { challengeToken: tok0, totpCode: '654321' },
              meta: { values: { totpCode: ['BigInt'] } },
            }),
          )
        : await sendRec(
            'POST',
            '/settings',
            { 'content-type': 'text/plain;charset=UTF-8', 'next-action': 'act_disable_mfa' },
            JSON.stringify([{ challengeToken: tok0, totpCode: '654321' }]),
          )
    // Reset server state back to active MFA before verification choreography runs.
    mfaEnabled = true
    const mintCallsBefore = mintCalls
    const counters: VerifyTelemetryCounterEvent[] = []
    const verdict = await verifyHostClaim(
      'step_up_bypass',
      {
        factorField: 'totpCode',
        statePath: 'mfaEnabled',
        terminalExchangeId: probe.id,
      },
      {
        factLog: log,
        personas: makePersonas(origin),
        transport,
        emit: ev => {
          if (ev.type === 'swarm.verify_finding.telemetry_counter') counters.push(ev)
        },
      },
      [rb.id, probe.id],
    )
    return { verdict, mintCallsDelta: mintCalls - mintCallsBefore, counters }
  }

  // SuperJSON + auto-detected upstream mint: confirms vulnerable, rejects enforced (0 FP), mints 3 arms.
  const sjVuln = await runStepUp({ mode: 'vulnerable', wire: 'superjson' })
  assert.equal(sjVuln.verdict.verified, true, JSON.stringify(sjVuln.verdict))
  assert.equal(
    sjVuln.mintCallsDelta,
    3,
    're-mints fresh single-use token for wrong, unauth, and probe',
  )
  assert.ok(sjVuln.counters.some(c => c.counter === STEP_UP_POLYGLOT_MINT_ARMS_COUNTER))
  const sjClean = await runStepUp({ mode: 'enforced', wire: 'superjson' })
  assert.equal(sjClean.verdict.verified, false, JSON.stringify(sjClean.verdict))

  // Array-rooted RSC Flight + auto-detected upstream mint: confirms vulnerable, rejects enforced (0 FP).
  const flVuln = await runStepUp({ mode: 'vulnerable', wire: 'flight' })
  assert.equal(flVuln.verdict.verified, true, JSON.stringify(flVuln.verdict))
  assert.equal(flVuln.mintCallsDelta, 3)
  assert.ok(flVuln.counters.some(c => c.counter === STEP_UP_POLYGLOT_MINT_ARMS_COUNTER))
  const flClean = await runStepUp({ mode: 'enforced', wire: 'flight' })
  assert.equal(flClean.verdict.verified, false, JSON.stringify(flClean.verdict))
})

// ===== 3. { captureId, slot } auto-base custody for differential & injection proves + kickoff hints =====

function makeProveHost(
  origin: string,
  extra?: {
    readonly capturedTemplate?: (id: string) =>
      | {
          readonly origin: string
          readonly method: string
          readonly pathAndQuery: string
          readonly headers: Readonly<Record<string, string>>
          readonly body?: string
        }
      | undefined
    readonly counters?: string[]
  },
): ProveHandlerHost {
  const transcript = new TranscriptStore(undefined, { runId: 'run-c26-captured-diff' })
  return {
    runId: 'run-c26-captured-diff',
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    ...(extra?.capturedTemplate ? { capturedTemplate: extra.capturedTemplate } : {}),
    bump: (counter: string) => {
      extra?.counters?.push(counter)
    },
    async runHttpExchange(args, nonce, stamps): Promise<ProveHttpExchangeResult> {
      const method = String(args.method ?? 'GET').toUpperCase()
      const pathAndQuery = String(args.path ?? '/')
      const headers = (args.headers ?? {}) as Record<string, string>
      const bodyStr = typeof args.body === 'string' ? args.body : undefined
      const t0 = Date.now()
      const res = await fetch(`${String(args.origin ?? origin)}${pathAndQuery}`, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      })
      const respBody = await res.text()
      const respHeaders = Object.fromEntries(res.headers)
      const rec = transcript.record({
        op: 'http',
        startedAt: t0,
        durationMs: Date.now() - t0,
        request: {
          origin: String(args.origin ?? origin),
          method,
          pathAndQuery,
          headers,
          bodyBytes: bodyStr ? Buffer.byteLength(bodyStr) : 0,
          bodySha256: createHash('sha256')
            .update(bodyStr ?? '')
            .digest('hex'),
          personaHandle: typeof args.persona === 'string' ? args.persona : null,
          nonce,
        },
        response: {
          status: res.status,
          headers: respHeaders,
          bodyBytes: Buffer.byteLength(respBody),
          bodySha256: createHash('sha256').update(respBody).digest('hex'),
          mediaType: respHeaders['content-type'] ?? 'application/json',
        },
        body: respBody,
        ...(bodyStr !== undefined ? { rawRequestBody: bodyStr } : {}),
        ...(stamps?.hostBooleanPair ? { hostBooleanPair: stamps.hostBooleanPair } : {}),
        ...(stamps?.hostExpressionChallenge
          ? { hostExpressionChallenge: stamps.hostExpressionChallenge }
          : {}),
      })
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: respHeaders,
        body: respBody,
        bodyPreview: respBody.slice(0, 120),
        bodyBytes: Buffer.byteLength(respBody),
        bodySha256: rec.response!.bodySha256,
        durationMs: rec.durationMs,
        personaHandle: rec.request?.personaHandle ?? null,
      }
    },
    runOob: async () => ({}),
    runRace: async () => ({}),
    scrubRecord: v => v,
  } as ProveHandlerHost
}

test('handleProveDifferential { captureId, slot } resolves from host.transcript & host.capturedTemplate, preserves cookies/CSRF/content-type/siblings, and confirms (0 FP)', async t => {
  const evalBoolFixture = (raw: string, vulnerable: boolean): Rec[] => {
    const rows: Rec[] = [
      { id: 1, title: 'Field Guide', category: 'books', sku: 'BK-101', price: 24, stock: 12 },
      { id: 2, title: 'Systems Manual', category: 'books', sku: 'BK-202', price: 39, stock: 7 },
    ]
    if (!vulnerable) return raw === 'books' ? rows : []
    if (raw === 'books') return rows
    const pred = parseBooleanPredicate(raw)
    if (pred && pred.baseValue === 'books') return pred.truth ? rows : []
    return []
  }

  // (a) Transcript-backed JSON POST requiring exact cookie, CSRF header, content-type, and sibling `org` param.
  const runJsonDiff = async (vulnerable: boolean) => {
    const seenHeaders: Array<Record<string, string | string[] | undefined>> = []
    const origin = await listen(t, async (req, res) => {
      if ((req.url ?? '') !== '/api/catalog/search' || req.method !== 'POST') {
        return reply(res, 404, { error: 'no_route' })
      }
      seenHeaders.push(req.headers)
      if (
        req.headers.cookie !== 'sid=live_cookie_42' ||
        req.headers['x-csrf-token'] !== 'csrf_tok_99'
      ) {
        return reply(res, 403, { error: 'csrf_or_cookie_missing' })
      }
      if (!String(req.headers['content-type'] ?? '').includes('application/json')) {
        return reply(res, 415, { error: 'bad_ct' })
      }
      const body = JSON.parse(await readBody(req)) as Rec
      if (body.org !== 'acme' || body.limit !== 10)
        return reply(res, 400, { error: 'missing_sibling' })
      const rows = evalBoolFixture(String(body.filter ?? ''), vulnerable)
      return reply(res, 200, { total: rows.length, matched: rows.length > 0, items: rows })
    })
    const counters: string[] = []
    const host = makeProveHost(origin, { counters })
    const cap = await host.runHttpExchange(
      {
        origin,
        method: 'POST',
        path: '/api/catalog/search',
        headers: {
          cookie: 'sid=live_cookie_42',
          'x-csrf-token': 'csrf_tok_99',
          'content-type': 'application/json; charset=utf-8',
        },
        body: JSON.stringify({ filter: 'books', org: 'acme', limit: 10 }),
      },
      'nonce-1',
    )
    assert.equal(cap.status, 200)
    const verdict = (await handleProveDifferential(
      host,
      { captureId: cap.exchangeId, slot: 'filter', vulnClass: 'sqli_boolean', rounds: 2 },
      'nonce-2',
    )) as Rec
    return { verdict, counters, seenHeaders }
  }

  const vuln = await runJsonDiff(true)
  assert.equal(vuln.verdict.confirmed, true, JSON.stringify(vuln.verdict))
  assert.ok(vuln.verdict.hostBooleanPair, 'HostMintedBooleanPairChallenge stamped automatically')
  assert.ok(vuln.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  assert.ok(
    vuln.seenHeaders.every(
      h => h.cookie === 'sid=live_cookie_42' && h['x-csrf-token'] === 'csrf_tok_99',
    ),
    'every differential arm preserved exact cookie & CSRF headers',
  )
  const clean = await runJsonDiff(false)
  assert.equal(clean.verdict.confirmed, false, JSON.stringify(clean.verdict))
  assert.ok(!clean.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))

  // (b) `host.capturedTemplate`-backed query GET capture preserving sibling query params.
  const originGet = await listen(t, async (req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (u.pathname !== '/api/items' || u.searchParams.get('sort') !== 'asc') {
      return reply(res, 400, { error: 'missing_sort_sibling' })
    }
    const q = u.searchParams.get('q') ?? ''
    const rows = evalBoolFixture(q, true)
    return reply(res, 200, { total: rows.length, matched: rows.length > 0, items: rows })
  })
  const tplCounters: string[] = []
  const tplHost = makeProveHost(originGet, {
    counters: tplCounters,
    capturedTemplate: id =>
      id === 'cap_get_1'
        ? {
            origin: originGet,
            method: 'GET',
            pathAndQuery: '/api/items?sort=asc&q=books',
            headers: { 'x-client': 'web' },
          }
        : undefined,
  })
  const tplVerdict = (await handleProveDifferential(
    tplHost,
    { captureId: 'cap_get_1', slot: 'q', vulnClass: 'sqli_boolean', rounds: 2 },
    'nonce-3',
  )) as Rec
  assert.equal(tplVerdict.confirmed, true, JSON.stringify(tplVerdict))
  assert.ok(tplCounters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))

  // (c) Fail-closed checks: unknown captureId, missing slot, non-2xx capture.
  const miss = (await handleProveDifferential(
    tplHost,
    { captureId: 'does_not_exist', slot: 'q', vulnClass: 'sqli_boolean' },
    'nonce-4',
  )) as Rec
  assert.equal(miss.confirmed, false)
  assert.equal(miss.rejectedBy, 'captured_exchange_not_found')
  const noSlot = (await handleProveDifferential(
    tplHost,
    { captureId: 'cap_get_1', vulnClass: 'sqli_boolean' },
    'nonce-5',
  )) as Rec
  assert.equal(noSlot.confirmed, false)
  assert.equal(noSlot.rejectedBy, 'captured_slot_missing')
  const non2xxCap = await tplHost.runHttpExchange(
    { origin: originGet, method: 'GET', path: '/api/items?q=books' },
    'nonce-6',
  )
  assert.equal(non2xxCap.status, 400)
  const non2xxVerdict = (await handleProveDifferential(
    tplHost,
    { captureId: non2xxCap.exchangeId, slot: 'q', vulnClass: 'sqli_boolean' },
    'nonce-7',
  )) as Rec
  assert.equal(non2xxVerdict.confirmed, false)
  assert.equal(non2xxVerdict.rejectedBy, 'captured_exchange_not_2xx')
})

test('handleProveInjection { captureId, slot } preserves headers/siblings and confirms evaluated arithmetic (0 FP) + kickoff hints prefer { captureId, slot }', async t => {
  const runInj = async (evaluates: boolean) => {
    const origin = await listen(t, async (req, res) => {
      if ((req.url ?? '') !== '/api/render' || req.method !== 'POST')
        return reply(res, 404, { error: 'no_route' })
      if (req.headers.cookie !== 'sid=inj_7' || req.headers['x-csrf-token'] !== 'csrf_inj_8') {
        return reply(res, 403, { error: 'csrf_missing' })
      }
      const body = JSON.parse(await readBody(req)) as Rec
      if (body.mode !== 'preview') return reply(res, 400, { error: 'missing_sibling' })
      const raw = String(body.tpl ?? '')
      const m = /^(\d+)\s*\*\s*(\d+)$/.exec(raw.trim())
      const rendered = evaluates && m ? String(Number(m[1]) * Number(m[2])) : raw
      return reply(res, 200, { rendered })
    })
    const counters: string[] = []
    const host = makeProveHost(origin, { counters })
    const cap = await host.runHttpExchange(
      {
        origin,
        method: 'POST',
        path: '/api/render',
        headers: {
          cookie: 'sid=inj_7',
          'x-csrf-token': 'csrf_inj_8',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ tpl: 'hello', mode: 'preview' }),
      },
      'nonce-inj-0',
    )
    const verdict = (await handleProveInjection(
      host,
      {
        captureId: cap.exchangeId,
        slot: 'tpl',
        expressionFamily: 'expression',
        vulnClass: 'code_eval',
      },
      'nonce-inj-1',
    )) as Rec
    return { verdict, counters }
  }

  const vuln = await runInj(true)
  assert.equal(vuln.verdict.confirmed, true, JSON.stringify(vuln.verdict))
  assert.ok(vuln.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  const clean = await runInj(false)
  assert.equal(clean.verdict.confirmed, false, JSON.stringify(clean.verdict))
  assert.ok(!clean.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))

  // Kickoff hints in `swarm-module-signals.ts` steer hunters to prefer `{ captureId, slot }`.
  assert.match(QUERY_INJECTION_HYPOTHESIS_KICKOFF_RULE, /\{ captureId, slot \}/)
  assert.match(EXPRESSION_EVAL_HYPOTHESIS_KICKOFF_RULE, /\{ captureId, slot \}/)
})
