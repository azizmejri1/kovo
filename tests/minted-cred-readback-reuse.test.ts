/**
 * Minted-credential read-back reuse for `tenancy_secondary_fk` (hermetic loopback app, untouched kernel):
 *   1. an UNCITED `anon` structured read authenticating only with the API key an approved persona minted is attributed
 *      to that persona and selected as the secondary-FK `plan.readback` (`structured`);
 *   2. the replayed read-back re-sends the promoted mint hop's sealed `cap:hop_<k>:*` handle (API-key-only endpoint);
 *   3. a static (never-minted) key or a key surfaced to two personas leaves the read unattributed (0 FP);
 *   4. `anon_control` still strips every credential header; the clean twin never confirms.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { attributedActorOf } from '../src/server/verify/compiler/trace-witness-cred-actor.ts'
import { isFailure, planTrace } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type After = { after: (fn: () => void | Promise<void>) => void }
const TOKENS: Readonly<Record<string, string>> = { 'tok-a-4471': 'org-a', 'tok-b-8823': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-4471',
  org_b_owner: 'tok-b-8823',
}
const SCOPES: Readonly<Record<string, readonly string[]>> = {
  'org-a': ['scp_a_7f3k2m9q', 'scp_a_2n8v5b1h'],
  'org-b': ['scp_b_4d8p1x6z'],
}
const STATIC_KEY = 'ak_static_orgb_7731c0'
const KEY_PLACEHOLDER = '{key}'

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  let s = ''
  for await (const c of req) s += c
  return s
}

/** Items app: bearer sessions list scopes / mint keys; `/api/items` accepts ONLY `x-api-key` (bearer -> 401). */
async function startApp(t: After) {
  const keys = new Map<string, string>([[STATIC_KEY, 'org-b']])
  const items: { id: string; tenant: string; scopeId: string; label: string }[] = []
  const state = { clean: false, next: 410 }
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!
      const raw = await readBody(req)
      if (route === '/api/items') {
        const tenant = keys.get(String(req.headers['x-api-key'] ?? ''))
        if (!tenant) return reply(res, 401, { error: 'api_key_required' })
        if (method === 'GET') {
          const data = items.filter(i => i.tenant === tenant).map(({ tenant: _t, ...i }) => i)
          return reply(res, 200, { data })
        }
        const body = JSON.parse(raw) as { scopeId?: string; label?: string }
        const scopeId = String(body.scopeId ?? '')
        if (state.clean && !SCOPES[tenant]!.includes(scopeId))
          return reply(res, 403, { error: 'forbidden' })
        const item = { id: `itm_${(state.next += 7)}k`, scopeId, label: String(body.label ?? '') }
        items.push({ ...item, tenant })
        return reply(res, 201, item)
      }
      const tenant = TOKENS[String(req.headers.authorization ?? '').replace(/^Bearer\s+/, '')]
      if (!tenant) return reply(res, 401, { error: 'auth_required' })
      if (method === 'GET' && route === '/api/scopes')
        return reply(res, 200, {
          data: SCOPES[tenant]!.map((id, i) => ({ id, name: `Scope ${i}` })),
        })
      if (method === 'POST' && route === '/api/keys') {
        const key = `ak_${tenant.replace('-', '')}_${Math.random().toString(16).slice(2, 12)}`
        keys.set(key, tenant)
        return reply(res, 201, { key })
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const reset = () => void items.splice(0)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, state, reset }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

function transportFor(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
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

/** Records steps as `actor: persona`; `{key}` binds the latest minted key. */
async function recordSteps(log: HostFactLog, origin: string, steps: readonly Step[]) {
  const transport = transportFor()
  const ids: string[] = []
  let lastKey = ''
  for (const s of steps) {
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...Object.fromEntries(
        Object.entries(s.headers ?? {}).map(([k, v]) => [k, v.replace(KEY_PLACEHOLDER, lastKey)]),
      ),
    }
    const res = await transport({
      origin,
      method: s.method,
      path: s.path,
      headers,
      ...(body ? { body } : {}),
      ...(s.persona === 'anon' ? {} : { principalId: s.persona }),
    })
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: s.path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    const parsed = JSON.parse(res.bodyText ?? '{}') as { key?: string }
    if (parsed.key) lastKey = parsed.key
  }
  return ids
}

const VICTIM_SCOPES: Step = { persona: 'org_a_owner', method: 'GET', path: '/api/scopes' }
const MINT_B: Step = { persona: 'org_b_owner', method: 'POST', path: '/api/keys' }
const anonWrite = (key: string): Step => ({
  persona: 'anon',
  method: 'POST',
  path: '/api/items',
  headers: { 'x-api-key': key },
  body: { scopeId: SCOPES['org-a']![0], label: 'Vendor onboarding tracker' },
})
const anonRead = (key: string): Step => ({
  persona: 'anon',
  method: 'GET',
  path: '/api/items',
  headers: { 'x-api-key': key },
})

/** victim scopes, mint, cited anon terminal write, UNCITED anon read-back; returns ids `[victim, mint, term, read]`. */
async function recordScenario(t: After, readKey: string = KEY_PLACEHOLDER) {
  const app = await startApp(t)
  const log = new HostFactLog()
  const steps = [VICTIM_SCOPES, MINT_B, anonWrite(KEY_PLACEHOLDER), anonRead(readKey)]
  const ids = await recordSteps(log, app.origin, steps)
  return { app, log, ids, personas: personasFor(app.origin) }
}

const planInput = (
  log: HostFactLog,
  ids: readonly string[],
  personas: Map<string, ResolvedPersona>,
) => ({
  sourceLog: log,
  exchangeIds: [ids[0]!, ids[2]!],
  terminalExchangeId: ids[2]!,
  oracle: 'tenancy_secondary_fk',
  personas,
  transport: transportFor(),
})

test('uncited anon read sending a persona-minted key is attributed and selected as the structured secondary-FK readback', async t => {
  const { log, ids, personas } = await recordScenario(t)
  const read = log.getExchange(ids[3]!)!
  assert.equal(read.actor, 'anon')
  assert.equal(attributedActorOf({ sourceLog: log, personas }, read), 'org_b_owner')
  const plan = planTrace(planInput(log, ids, personas))
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.witnessMode, 'secondary_fk_write')
  assert.equal(plan.terminal.persona, 'org_b_owner')
  assert.ok(
    plan.hops.some(h => h.fact.exchangeId === ids[1]),
    'mint promoted to a hop',
  )
  assert.equal(plan.readback?.fact.exchangeId, ids[3])
  assert.equal(plan.readback?.persona, 'org_b_owner')
  const hopHandles = new Set(plan.hopCredentialBindings.map(b => b.handle))
  const rbCreds = plan.stepCredBindings.get(ids[3]!) ?? []
  assert.equal(rbCreds.length, 1)
  assert.equal(rbCreds[0]!.headerName, 'x-api-key')
  assert.ok(hopHandles.has(rbCreds[0]!.handle), 'read-back reuses the sealed promoted-hop handle')
})

test('replayed read-back re-sends the promoted hop key; anon_control strips credentials; clean twin 0 FP', async t => {
  const verdicts: Record<string, boolean> = {}
  for (const twin of ['vuln', 'clean'] as const) {
    const { app, log, ids, personas } = await recordScenario(t)
    app.reset()
    app.state.clean = twin === 'clean'
    const replay = await replayTraceWithHostCanaries(planInput(log, ids, personas))
    if (twin === 'vuln') {
      assert.ok(replay.ok, JSON.stringify(replay))
      assert.equal(replay.witnessMode, 'secondary_fk_write')
    }
    if (replay.ok) {
      for (const round of replay.rounds) {
        const probe = round.factLog.getExchange(round.arms.attacker_probe!)!
        const handle = probe.requestHeaders['x-api-key'] ?? ''
        assert.match(handle, /^cap:hop_\d+:/)
        for (const arm of ['readback_before', 'readback_after'] as const) {
          const rb = round.factLog.getExchange(round.arms[arm]!)!
          assert.equal(rb.requestHeaders['x-api-key'], handle, `${twin}: ${arm} reuses hop key`)
          assert.equal(rb.status, 200, `${twin}: ${arm} authenticated`)
        }
        const anon = round.factLog.getExchange(round.arms.anon_control!)!
        assert.ok(
          !Object.keys(anon.requestHeaders).some(k =>
            ['x-api-key', 'authorization', 'cookie'].includes(k.toLowerCase()),
          ),
          'anon_control strips every credential header',
        )
      }
    }
    verdicts[twin] = settleKernelVerdict({
      replay,
      personas,
      oracle: 'tenancy_secondary_fk',
    }).verified
  }
  assert.equal(verdicts.vuln, true)
  assert.equal(verdicts.clean, false)
})

test('static (never-minted) key on the read-back stays unattributed and is never the readback', async t => {
  const { log, ids, personas } = await recordScenario(t, STATIC_KEY)
  const read = log.getExchange(ids[3]!)!
  assert.equal(read.status, 200)
  assert.equal(attributedActorOf({ sourceLog: log, personas }, read), null)
  const plan = planTrace(planInput(log, ids, personas))
  assert.ok(isFailure(plan) || plan.readback?.fact.exchangeId !== ids[3], JSON.stringify(plan))
  const replay = await replayTraceWithHostCanaries(planInput(log, ids, personas))
  const verdict = settleKernelVerdict({ replay, personas, oracle: 'tenancy_secondary_fk' })
  assert.equal(verdict.verified, false)
})

test('key also surfaced to a second persona before the read-back stays unattributed', async t => {
  const { log, ids, personas } = await recordScenario(t)
  const mint = log.getExchange(ids[1]!)!
  const read = log.getExchange(ids[3]!)!
  const key = (JSON.parse(mint.rawResponseBody!) as { key: string }).key
  log.recordExchange({
    exchangeId: 'src_listing',
    seq: read.seq - 0.5,
    origin: mint.origin,
    method: 'GET',
    pathAndQuery: '/api/keys',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ keys: [key] }),
    actor: 'org_a_owner',
  })
  assert.equal(
    attributedActorOf({ sourceLog: log, personas }, log.getExchange(ids[2]!)!),
    'org_b_owner',
  )
  assert.equal(attributedActorOf({ sourceLog: log, personas }, read), null)
  const plan = planTrace(planInput(log, ids, personas))
  assert.ok(isFailure(plan) || plan.readback?.fact.exchangeId !== ids[3], JSON.stringify(plan))
})
