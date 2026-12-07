/**
 * Victim-setup replay resilience (`victim_setup_failed` class), hermetic loopback app + pure seed-tier units:
 *   1. a client-authored echoed slug (`code: "custom_slug_1"`) outranks a closed-set enum seed (`kind: "text"`);
 *   2. a unique sibling (`code` / `email`) that collides on replay (`409`) is salted format-preservingly; rejected
 *      attempts never reach the round's fact log and round 1 reuses the learned slots on its first send;
 *   3. a lower-case enum seed rejected `422` rolls back to the next seed candidate;
 *   4. a session-minted `x-api-key` on the victim setup is re-minted before the anchor and bound as a sealed
 *      `cap:aux_<k>:<path>` handle (never logged raw, never on `anon_control`); over the round cap fails closed.
 * Every verdict comes from the untouched kernel; clean twins (tenant-checked read) never confirm (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { WITNESS_REPLAY_RECOVERY_BUDGETS } from '../src/server/run-safety-budgets.ts'
import {
  settleKernelVerdict,
  type VerifyTelemetryCounterEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  isFailure,
  planTrace,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import {
  seedSlotCandidatesOf,
  seedSlotsOf,
} from '../src/server/verify/compiler/trace-witness-seed-slots.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
const WHO: Readonly<Record<string, { handle: string; tenant: string; email: string }>> = {
  'tok-a-7731': { handle: 'org_a_owner', tenant: 'org-a', email: 'alice@a.test' },
  'tok-b-8842': { handle: 'org_b_owner', tenant: 'org-b', email: 'bob@b.test' },
}
const TOKEN_OF: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(WHO).map(([tok, w]) => [w.handle, tok]),
)
const SNAKE_RE = /^[a-z][a-z0-9_]*$/
const ALLOWED_MODES: ReadonlySet<string> = new Set(['default', 'strict'])

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  let s = ''
  for await (const c of req) s += c
  return s
}

/** Attribute app: unique `(tenant, code)` + `(tenant, email)`, snake-case `code`, closed-set `mode`, optional API key. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }) {
  const attrs = new Map<string, Rec & { id: string; tenant: string }>()
  const keys = new Map<string, string>()
  const state = { clean: false, requireKey: false, rotateKeys: true, next: 900, keySeq: 0 }
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (req.url ?? '/').split('?')[0]!.split('/').filter(Boolean)
      const who = WHO[String(req.headers.authorization ?? '').replace(/^Bearer\s+/, '')]
      if (!who) return reply(res, 401, { error: 'auth_required' })
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? (JSON.parse(raw) as Rec) : {}
      const route = parts.join('/')
      if (method === 'POST' && route === 'api/keys') {
        state.keySeq += 1
        const key = `ak_${who.tenant.replace('-', '')}_${state.keySeq}${Math.random().toString(16).slice(2, 10)}`
        if (state.rotateKeys || !keys.has(who.tenant)) keys.set(who.tenant, key)
        keys.set(key, who.tenant)
        return reply(res, 201, { key })
      }
      if (method === 'POST' && route === 'api/attrs') {
        const sentKey = String(req.headers['x-api-key'] ?? '')
        const keyOk = state.rotateKeys
          ? keys.get(who.tenant) === sentKey
          : keys.get(sentKey) === who.tenant
        if (state.requireKey && !keyOk) return reply(res, 401, { error: 'api_key_required' })
        const code = body.code === undefined ? undefined : String(body.code)
        if (code !== undefined && !SNAKE_RE.test(code)) return reply(res, 422, { field: 'code' })
        if (body.mode !== undefined && !ALLOWED_MODES.has(String(body.mode)))
          return reply(res, 422, { field: 'mode' })
        const mine = [...attrs.values()].filter(a => a.tenant === who.tenant)
        if (code !== undefined && mine.some(a => a.code === code))
          return reply(res, 409, { error: 'conflict', field: 'code' })
        if (body.email !== undefined && mine.some(a => a.email === body.email))
          return reply(res, 409, { error: 'conflict', field: 'email' })
        const attr = { ...body, id: `at_${(state.next += 7)}x`, tenant: who.tenant }
        attrs.set(attr.id, attr)
        return reply(res, 201, attr)
      }
      if (method === 'GET' && parts[0] === 'api' && parts[1] === 'leaky' && parts.length === 4) {
        const attr = attrs.get(parts[3]!)
        if (!attr || (state.clean && attr.tenant !== who.tenant))
          return reply(res, 404, { error: 'not_found' })
        return reply(res, 200, attr)
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as AddressInfo).port
  return { origin: `http://127.0.0.1:${port}`, state }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  return new Map(
    Object.entries(WHO).map(([tok, w]) => [
      w.handle,
      {
        id: `p_${w.handle}`,
        handle: w.handle,
        roleLabel: `${w.handle} (${w.tenant} owner)`,
        tenantRef: w.tenant,
        privilege: 'owner',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: 'Authorization',
        loginConfig: { adapter: 'json', email: w.email },
        secret: tok,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

function transportFor(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKEN_OF[req.principalId] : undefined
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

interface Step {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly body?: unknown
  readonly headers?: Record<string, string>
}

/** Records steps; `{id}` binds the latest created id and `{key}` the latest minted API key. */
async function recordSteps(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
): Promise<string[]> {
  const transport = transportFor()
  const ids: string[] = []
  let [lastId, lastKey] = ['', '']
  for (const s of steps) {
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...Object.fromEntries(
        Object.entries(s.headers ?? {}).map(([k, v]) => [k, v.replace('{key}', lastKey)]),
      ),
    }
    const path = s.path.replace('{id}', lastId)
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    const parsed = JSON.parse(res.bodyText ?? '{}') as { id?: string; key?: string }
    if (parsed.id) lastId = parsed.id
    if (parsed.key) lastKey = parsed.key
  }
  return ids
}

const READ: Step = { persona: 'org_b_owner', method: 'GET', path: '/api/leaky/attrs/{id}' }
const create = (body: Rec, headers?: Record<string, string>): Step => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: '/api/attrs',
  body,
  ...(headers ? { headers } : {}),
})

async function replayBothTwins(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  cite: (ids: readonly string[]) => readonly string[],
  setup?: (state: { requireKey: boolean; rotateKeys: boolean }) => void,
) {
  const out: Record<
    'vuln' | 'clean',
    Awaited<ReturnType<typeof replayTraceWithHostCanaries>>
  > = {} as never
  const verdicts: Record<string, boolean> = {}
  const counters: VerifyTelemetryCounterEvent[] = []
  for (const twin of ['vuln', 'clean'] as const) {
    const app = await startApp(t)
    setup?.(app.state)
    const log = new HostFactLog()
    const ids = await recordSteps(log, app.origin, steps)
    const personas = personasFor(app.origin)
    app.state.clean = twin === 'clean'
    const exchangeIds = cite(ids)
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: exchangeIds.at(-1)!,
      personas,
      transport: transportFor(),
      emitTelemetryCounter: e => counters.push(e),
    })
    out[twin] = replay
    verdicts[twin] = settleKernelVerdict({ replay, personas }).verified
  }
  return { replays: out, verdicts, counters }
}

const setupFacts = (
  replay: Awaited<ReturnType<typeof replayTraceWithHostCanaries>>,
  round: number,
) => {
  assert.ok(replay.ok, JSON.stringify(replay))
  const r = replay.rounds[round]!
  return r.factLog
    .orderedExchanges()
    .filter(f => f.method === 'POST' && f.pathAndQuery === '/api/attrs')
}

// ---- Pure seed tiers ----

function step(seq: number, persona: string, body: Rec, response: Rec): TraceStep {
  const raw = JSON.stringify(body)
  const headers = { 'content-type': 'application/json' }
  const fact = {
    exchangeId: `x_${seq}`,
    seq,
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: '/api/attrs',
    status: 201,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: headers,
    rawResponseBody: JSON.stringify(response),
    actor: persona,
  }
  const tpl = decodeTemplate({
    origin: fact.origin,
    method: 'POST',
    path: fact.pathAndQuery,
    headers,
    body: raw,
  })
  return { fact, persona, tpl } as unknown as TraceStep
}

test('seed tiers: an echoed client-authored slug outranks a closed-set enum; a minted slug never seeds', () => {
  const body = { scopeId: 'env_a1', code: 'custom_slug_1', kind: 'text' }
  const s = step(5, 'org_a_owner', body, { id: 'at_1', ...body })
  const log = new HostFactLog()
  const seeds = seedSlotsOf([s], '', '', log)
  const seedPath = seeds.get(s)?.[0] ?? ''
  assert.match(seedPath, /code$/, `seeded ${seedPath}`)
  const candidates = seedSlotCandidatesOf(s, '', '', log)
  assert.deepEqual(
    candidates.map(c => c.tier),
    ['client_slug', 'lower_enum'],
    JSON.stringify(candidates),
  )
  // Negative control: the target minted `custom_slug_1` (first sighted in an earlier response) -> stays an id ref.
  const minted = new HostFactLog()
  minted.recordExchange({
    exchangeId: 'x_mint',
    origin: 'http://app.test',
    method: 'GET',
    pathAndQuery: '/api/codes',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ next: 'custom_slug_1' }),
    actor: 'org_a_owner',
  })
  const s2 = step(minted.size + 1, 'org_a_owner', body, { id: 'at_1', ...body })
  assert.match(seedSlotsOf([s2], '', '', minted).get(s2)?.[0] ?? '', /kind$/)
})

// ---- Loopback: conflict-reactive setup recovery ----

test('409 unique code: sibling salted (snake grammar kept), clean round log, round 1 learned; clean twin 0 FP', async t => {
  const steps = [create({ code: 'attr_one', title: 'Quarterly vendor review notes' }), READ]
  const { replays, verdicts } = await replayBothTwins(t, steps, ids => ids)
  for (const round of [0, 1]) {
    const facts = setupFacts(replays.vuln, round)
    assert.deepEqual(
      facts.map(f => f.status),
      [201],
      `round ${round}: rejected attempts never recorded`,
    )
    const sent = JSON.parse(facts[0]!.rawRequestBody ?? '{}') as Rec
    assert.match(String(sent.code), /^attr_one_k[0-9a-f]{8}$/)
    assert.ok(SNAKE_RE.test(String(sent.code)))
  }
  assert.equal(verdicts.vuln, true, JSON.stringify(replays.vuln))
  assert.equal(verdicts.clean, false)
})

test('409 unique email: domain-preserving salt; vulnerable confirms, clean twin rejects (0 FP)', async t => {
  const steps = [
    create({ email: 'invitee@example.test', title: 'Onboarding checklist draft' }),
    READ,
  ]
  const { replays, verdicts } = await replayBothTwins(t, steps, ids => ids)
  const sent = JSON.parse(setupFacts(replays.vuln, 0)[0]!.rawRequestBody ?? '{}') as Rec
  assert.match(String(sent.email), /^invitee_k[0-9a-f]{8}@example\.test$/)
  assert.equal(verdicts.vuln, true, JSON.stringify(replays.vuln))
  assert.equal(verdicts.clean, false)
})

test('422 enum seed rolls back to the next seed candidate; vulnerable confirms, clean twin rejects (0 FP)', async t => {
  const steps = [create({ scopeId: 'env_a1', code: 'my_key', mode: 'default' }), READ]
  const { replays, verdicts } = await replayBothTwins(t, steps, ids => ids)
  for (const round of [0, 1]) {
    const facts = setupFacts(replays.vuln, round)
    assert.deepEqual(
      facts.map(f => f.status),
      [201],
    )
    const sent = JSON.parse(facts[0]!.rawRequestBody ?? '{}') as Rec
    assert.equal(sent.mode, 'default', 'closed-set enum keeps its recorded value')
    assert.equal(sent.code, replays.vuln.ok ? replays.vuln.rounds[round]!.victimCanary : '')
  }
  assert.equal(verdicts.vuln, true, JSON.stringify(replays.vuln))
  assert.equal(verdicts.clean, false)
})

test('non-conflict refusals never retry: no sibling candidates -> victim_setup_failed with the original status', async t => {
  const app = await startApp(t)
  const log = new HostFactLog()
  const ids = await recordSteps(log, app.origin, [
    create({ title: 'Single prose field only' }),
    READ,
  ])
  app.state.requireKey = true
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    terminalExchangeId: ids[1]!,
    personas: personasFor(app.origin),
    transport: transportFor(),
  })
  assert.ok(!replay.ok && replay.failureCode === 'victim_setup_failed', JSON.stringify(replay))
  assert.ok(!replay.ok && replay.detail.includes('HTTP 401'))
})

// ---- Loopback: auxiliary x-* credential mints ----

test('session-minted x-api-key on the victim setup is re-minted per round as a sealed aux handle (0 FP)', async t => {
  const mintKey: Step = { persona: 'org_a_owner', method: 'POST', path: '/api/keys' }
  const steps = [
    mintKey,
    create({ title: 'Partner rollout tracker' }, { 'x-api-key': '{key}' }),
    READ,
  ]
  const { replays, verdicts } = await replayBothTwins(
    t,
    steps,
    ids => ids.slice(1),
    s => void (s.requireKey = true),
  )
  assert.ok(replays.vuln.ok, JSON.stringify(replays.vuln))
  for (const round of replays.vuln.rounds) {
    const facts = round.factLog.orderedExchanges()
    assert.equal(facts[0]!.pathAndQuery, '/api/keys', 'aux mint runs before every kernel anchor')
    const setup = facts.find(f => f.pathAndQuery === '/api/attrs')!
    assert.equal(setup.status, 201)
    assert.match(
      setup.requestHeaders['x-api-key'] ?? '',
      /^cap:aux_1:/,
      'logged as the sealed handle only',
    )
    const anon = round.factLog.getExchange(round.arms.anon_control!)!
    assert.ok(!Object.keys(anon.requestHeaders).some(k => k.toLowerCase() === 'x-api-key'))
    assert.ok(round.capabilities.some(c => c.startsWith('cap:aux_1:')))
  }
  assert.equal(verdicts.vuln, true, JSON.stringify(replays.vuln))
  assert.equal(verdicts.clean, false)
})

test('aux credential mints over maxAuxCredMintStepsPerRound fail closed with capability_unbound + telemetry', async t => {
  const app = await startApp(t)
  app.state.requireKey = true
  app.state.rotateKeys = false
  const n = WITNESS_REPLAY_RECOVERY_BUDGETS.maxAuxCredMintStepsPerRound + 1
  const steps: Step[] = []
  for (let i = 0; i < n; i += 1)
    steps.push(
      { persona: 'org_a_owner', method: 'POST', path: '/api/keys' },
      create({ title: `Planning memo number ${i}` }, { 'x-api-key': '{key}' }),
    )
  const log = new HostFactLog()
  const ids = await recordSteps(log, app.origin, [...steps, READ])
  const cited = ids.filter((_, i) => i % 2 === 1 || i === ids.length - 1)
  const counters: VerifyTelemetryCounterEvent[] = []
  const planned = planTrace({
    sourceLog: log,
    exchangeIds: cited,
    terminalExchangeId: cited.at(-1)!,
    personas: personasFor(app.origin),
    transport: transportFor(),
    emitTelemetryCounter: e => counters.push(e),
  })
  assert.ok(
    isFailure(planned) && planned.failureCode === 'capability_unbound',
    JSON.stringify(planned),
  )
  assert.ok(counters.some(c => c.counter === 'verify.witness_replay.aux_cred_mint_limit_exceeded'))
})
