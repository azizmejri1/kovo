/**
 * 6-Protocol positive + clean-twin `0`-FP loopback suite (defensive QA, differential probe).
 *
 * A hermetic `node:http` loopback app exposes the same record-read operation over REST (path +
 * query), GraphQL (variables + inline args), tRPC (GET SuperJSON `?input=` + POST batch), JSON-RPC
 * 2.0 (single + batch), Next-Action Flight, form-urlencoded and multipart. One instance is the
 * vulnerable build (no tenant check), the other the clean twin (tenant check; GraphQL/tRPC/JSON-RPC
 * deny with HTTP 200 error envelopes). Kovo's `RequestCompiler` + `resolveEntitySlots` compile the
 * control/variant envelopes; the vulnerable build must confirm, the clean twin must stay at `0` FP.
 * The floor boolean carriers, the trace-proof binding, and `prove-hypothesis-compiler` are driven
 * over the same envelopes.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { resolveEntitySlots } from '../src/server/protocol/entity-slot.ts'
import { decodeProtocolResponse, isSemanticDenial } from '../src/server/protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileVariant,
  decodeTemplate,
  type WireOperationInput,
} from '../src/server/protocol/request-compiler.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import {
  extractFloorBooleanBaseAndStyle,
  readFloorBooleanCarrier,
  writeFloorBooleanCarrier,
  writeFloorBooleanSlot,
} from '../src/server/verify/floor/floor-boolean-carriers.ts'
import {
  floorRecipe,
  runFloorRecipe,
  type FloorRequestSpec,
} from '../src/server/verify/floor/floor-recipes.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  executeProofPlan,
  type EntityFactoryLike,
  type ProofCompilerTransport,
} from '../src/server/verify/inline/prove-hypothesis-compiler.ts'
import type { ProveHypothesisSpec } from '../src/server/verify/inline/prove-hypothesis-types.ts'

const ATTACKER_ID = 'rec_b_2002'
const VICTIM_ID = 'rec_a_1001'
const TOKENS: Readonly<Record<string, string>> = { tok_a_qa: 'org-a', tok_b_qa: 'org-b' }
const MP_BOUNDARY = 'kovoQaBoundary7'

interface LoopRecord {
  readonly id: string
  readonly tenant: string
  readonly title: string
}

interface Loopback {
  readonly origin: string
  readonly store: Map<string, LoopRecord>
  close(): Promise<void>
}

function seedStore(): Map<string, LoopRecord> {
  return new Map([
    [VICTIM_ID, { id: VICTIM_ID, tenant: 'org-a', title: 'kovo_canary_victim_a7f3' }],
    [ATTACKER_ID, { id: ATTACKER_ID, tenant: 'org-b', title: 'kovo_canary_self_b91d' }],
  ])
}

const between = (text: string, open: string, close: string): string => {
  const i = text.indexOf(open)
  if (i < 0) return ''
  const j = text.indexOf(close, i + open.length)
  return j < 0 ? '' : text.slice(i + open.length, j)
}

const asObj = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}

/** Hermetic loopback app: `vulnerable` skips the tenant check; the clean twin enforces it. */
async function startLoopback(vulnerable: boolean): Promise<Loopback> {
  const store = seedStore()
  const read = (tenant: string | undefined, id: string): LoopRecord | null => {
    const rec = store.get(id)
    return rec && (vulnerable || rec.tenant === tenant) ? rec : null
  }
  const handle = (req: IncomingMessage, raw: string, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://loopback.invalid')
    const auth = (req.headers.authorization ?? '').replace('Bearer ', '')
    const tenant = TOKENS[auth]
    const send = (status: number, payload: unknown, ct = 'application/json'): void => {
      res.writeHead(status, { 'content-type': ct })
      res.end(typeof payload === 'string' ? payload : JSON.stringify(payload))
    }
    if (!tenant) return send(401, { error: 'unauthenticated' })
    const json = (() => {
      try {
        return JSON.parse(raw) as unknown
      } catch {
        return undefined
      }
    })()
    const rest = (id: string) => {
      const rec = read(tenant, id)
      return rec ? send(200, rec) : send(403, { error: 'forbidden' })
    }
    const p = url.pathname
    if (p.startsWith('/api/records/')) return rest(p.slice('/api/records/'.length))
    if (p === '/api/records') return rest(url.searchParams.get('recordId') ?? '')
    if (p === '/graphql') {
      const body = asObj(json)
      const id =
        String(asObj(body.variables).id ?? '') || between(String(body.query ?? ''), 'id: "', '"')
      const rec = read(tenant, id)
      return rec
        ? send(200, { data: { record: rec } })
        : send(200, {
            data: { record: null },
            errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
          })
    }
    const trpcOut = (id: string) => {
      const rec = read(tenant, id)
      return rec
        ? { result: { data: { json: rec } } }
        : {
            error: {
              json: {
                message: 'Forbidden',
                code: -32003,
                data: { code: 'FORBIDDEN', httpStatus: 403 },
              },
            },
          }
    }
    if (p === '/api/trpc/record.get' && req.method === 'GET') {
      const input = asObj(JSON.parse(url.searchParams.get('input') ?? '{}') as unknown)
      return send(200, trpcOut(String(asObj(input.json).recordId ?? '')))
    }
    if (p === '/api/trpc/record.update') {
      const calls = Object.values(asObj(json)).map(c => String(asObj(asObj(c).json).recordId ?? ''))
      return send(200, calls.map(trpcOut))
    }
    if (p === '/rpc') {
      const one = (c: unknown) => {
        const call = asObj(c)
        if (call.method === 'health.ping') return { jsonrpc: '2.0', result: 'pong', id: call.id }
        const rec = read(tenant, String(asObj(call.params).recordId ?? ''))
        return rec
          ? { jsonrpc: '2.0', result: rec, id: call.id }
          : { jsonrpc: '2.0', error: { code: -32003, message: 'Forbidden' }, id: call.id }
      }
      return send(200, Array.isArray(json) ? json.map(one) : one(json))
    }
    if (p === '/app' && req.headers['next-action'] === '7f00ab12cd') {
      const rec = read(tenant, String((json as unknown[] | undefined)?.[0] ?? ''))
      return rec
        ? send(200, `0:${JSON.stringify(rec)}\n`, 'text/x-component')
        : send(403, '0:{"error":"forbidden"}\n', 'text/x-component')
    }
    if (p === '/records/lookup') return rest(new URLSearchParams(raw).get('recordId') ?? '')
    if (p === '/records/upload') return rest(between(raw, 'name="recordId"\r\n\r\n', '\r\n'))
    return send(404, { error: 'not_found' })
  }
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handle(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    store,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

interface WireCase {
  readonly name: string
  /** Operation carrying `id`: `op(ATTACKER_ID)` is the template, `op(VICTIM_ID)` the exact target. */
  readonly op: (id: string) => WireOperationInput
  readonly slotPath: string
  /** Clean twin denies with an HTTP 200 protocol error envelope. */
  readonly denial200?: boolean
}

const JSON_CT = { 'content-type': 'application/json' }
const trpcInput = (id: string) => encodeURIComponent(JSON.stringify({ json: { recordId: id } }))
const MP_CT = { 'content-type': `multipart/form-data; boundary=${MP_BOUNDARY}` }
const multipartBody = (id: string) =>
  `--${MP_BOUNDARY}\r\nContent-Disposition: form-data; name="recordId"\r\n\r\n${id}\r\n` +
  `--${MP_BOUNDARY}\r\nContent-Disposition: form-data; name="view"\r\n\r\nfull\r\n--${MP_BOUNDARY}--\r\n`
const GQL_VARS_DOC = 'query Rec($id: ID!) { record(id: $id) { id title } }'
const gqlInlineDoc = (id: string) => `{ record(id: "${id}") { id title } }`
const rpcCall = (id: string) => ({
  jsonrpc: '2.0',
  method: 'record.get',
  params: { recordId: id },
  id: 7,
})
const rpcBatch = (id: string) => [
  { jsonrpc: '2.0', method: 'health.ping', params: {}, id: 1 },
  { jsonrpc: '2.0', method: 'record.get', params: { recordId: id }, id: 2 },
]

const post = (path: string, body: unknown, headers?: Record<string, string>) => ({
  method: 'POST',
  path,
  body,
  ...(headers ? { headers } : {}),
})
const FLIGHT_HEADERS = { 'next-action': '7f00ab12cd', 'content-type': 'text/plain;charset=UTF-8' }
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }

const CASES: readonly WireCase[] = [
  {
    name: 'REST path',
    op: id => ({ method: 'GET', path: `/api/records/${id}` }),
    slotPath: 'path.2',
  },
  {
    name: 'REST query',
    op: id => ({ method: 'GET', path: `/api/records?recordId=${id}` }),
    slotPath: 'query.recordId',
  },
  {
    name: 'GraphQL variables',
    op: id => post('/graphql', { query: GQL_VARS_DOC, variables: { id } }),
    slotPath: 'body.variables.id',
    denial200: true,
  },
  {
    name: 'GraphQL inline args',
    op: id => post('/graphql', { query: gqlInlineDoc(id) }),
    slotPath: 'body.query.arg.id',
    denial200: true,
  },
  {
    name: 'tRPC GET SuperJSON input',
    op: id => ({ method: 'GET', path: `/api/trpc/record.get?input=${trpcInput(id)}` }),
    slotPath: 'query.input.json.recordId',
    denial200: true,
  },
  {
    name: 'tRPC POST batch',
    op: id =>
      post('/api/trpc/record.update?batch=1', { 0: { json: { recordId: id, note: 'qa' } } }),
    slotPath: 'body.0.json.recordId',
    denial200: true,
  },
  {
    name: 'JSON-RPC single',
    op: id => post('/rpc', rpcCall(id)),
    slotPath: 'body.params.recordId',
    denial200: true,
  },
  {
    name: 'JSON-RPC batch',
    op: id => post('/rpc', rpcBatch(id)),
    slotPath: 'body.1.params.recordId',
    denial200: true,
  },
  {
    name: 'Next-Action Flight',
    op: id => post('/app', JSON.stringify([id]), FLIGHT_HEADERS),
    slotPath: 'body.0',
  },
  {
    name: 'form-urlencoded',
    op: id => post('/records/lookup', `recordId=${id}&view=full`, FORM_CT),
    slotPath: 'body.recordId',
  },
  {
    name: 'multipart',
    op: id => post('/records/upload', multipartBody(id), MP_CT),
    slotPath: 'body.recordId',
  },
]

interface Sent {
  readonly status: number
  readonly text: string
  readonly denied: boolean
}

async function sendCompiled(
  origin: string,
  req: { method: string; path: string; headers: Readonly<Record<string, string>>; body?: string },
  token: string,
): Promise<Sent> {
  const res = await fetch(`${origin}${req.path}`, {
    method: req.method,
    headers: { ...req.headers, authorization: `Bearer ${token}` },
    ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
  })
  const text = await res.text()
  const headers = { 'content-type': res.headers.get('content-type') ?? '' }
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    json = undefined
  }
  const decoded = decodeProtocolResponse(
    {
      origin,
      method: req.method,
      path: req.path,
      headers: req.headers,
      ...(req.body ? { body: req.body } : {}),
    },
    { status: res.status, headers, body: text, ...(json !== undefined ? { json } : {}) },
  )
  return { status: res.status, text, denied: isSemanticDenial(decoded) }
}

const bodyOf = (b: string | undefined, expected: unknown): unknown =>
  typeof expected === 'string' || b === undefined ? b : JSON.parse(b)

test('6-protocol loopback: compiled envelopes confirm on vulnerable builds and stay 0-FP on clean twins', async () => {
  const [vuln, clean] = await Promise.all([startLoopback(true), startLoopback(false)])
  try {
    for (const c of CASES) {
      const tpl = decodeTemplate(c.op(ATTACKER_ID))
      const want = c.op(VICTIM_ID)
      const slots = resolveEntitySlots(tpl.tree, { ledgerValues: [ATTACKER_ID] })
      assert.equal(slots[0]?.slotPath, c.slotPath, `${c.name}: resolved EntitySlot`)
      assert.equal(slots[0]?.source, 'ledger_value_match', `${c.name}: slot source`)
      const control = compileControlEnvelope(tpl)
      const target = compileVariant(tpl, { slotPath: c.slotPath, value: VICTIM_ID })
      assert.ok(control.ok && target.ok, `${c.name}: control + target compile`)
      assert.equal(target.request.path, want.path, `${c.name}: compiled target path`)
      assert.deepEqual(bodyOf(target.request.body, want.body), want.body, `${c.name}: body`)
      assert.equal(
        target.request.operationKey,
        tpl.operationKey,
        `${c.name}: I1 operation identity`,
      )
      assert.equal(control.request.operationKey, tpl.operationKey, `${c.name}: control identity`)
      assert.deepEqual(target.patchedSlotPaths, [c.slotPath], `${c.name}: single patched slot`)

      for (const app of [vuln, clean]) {
        const isVuln = app === vuln
        const ctl = await sendCompiled(app.origin, control.request, 'tok_b_qa')
        const tgt = await sendCompiled(app.origin, target.request, 'tok_b_qa')
        const victimCanary = app.store.get(VICTIM_ID)!.title
        const selfCanary = app.store.get(ATTACKER_ID)!.title
        assert.ok(
          ctl.text.includes(selfCanary) && !ctl.denied,
          `${c.name}: control reads own record`,
        )
        assert.ok(
          !ctl.text.includes(victimCanary),
          `${c.name}: control never carries victim canary`,
        )
        const confirmed =
          tgt.status >= 200 && tgt.status < 300 && !tgt.denied && tgt.text.includes(victimCanary)
        assert.equal(confirmed, isVuln, `${c.name} (${isVuln ? 'vulnerable' : 'clean twin'})`)
        if (!isVuln) {
          assert.ok(tgt.denied || tgt.status >= 400, `${c.name}: clean twin rejects cleanly`)
          if (c.denial200) {
            assert.equal(tgt.status, 200, `${c.name}: clean twin uses an HTTP 200 envelope`)
            assert.equal(
              tgt.denied,
              true,
              `${c.name}: HTTP 200 error envelope is a semantic denial`,
            )
          }
        }
      }
    }
  } finally {
    await Promise.all([vuln.close(), clean.close()])
  }
})

test('JSON-RPC / Next-Action control nodes stay immutable (I1) — method, jsonrpc, id, action header', () => {
  const rpc = decodeTemplate({ method: 'POST', path: '/rpc', body: rpcCall(ATTACKER_ID) })
  for (const slotPath of ['body.method', 'body.jsonrpc', 'body.id']) {
    const r = compileVariant(rpc, { slotPath, value: 'record.delete' })
    assert.equal(r.ok, false, slotPath)
    if (!r.ok) assert.equal(r.reasonCode, 'immutable_control_slot')
  }
  const flight = decodeTemplate(CASES.find(c => c.name === 'Next-Action Flight')!.op(ATTACKER_ID))
  const r = compileVariant(flight, { slotPath: 'header.next-action', value: 'ffff0000' })
  assert.equal(r.ok, false)
})

test('floor boolean carriers resolve and write structured-envelope slots through the RequestCompiler', () => {
  const mint = (baseValue: string, style: string, carrier: string, slotPath: string) =>
    ({ baseValue, style, carrier, slotPath }) as const
  const gqlDoc = 'query S($q: String) { search(q: $q) { id } }'
  const gqlBody = (q: string) => ({ query: gqlDoc, variables: { filter: { q } } })
  const gqlEnv = { method: 'POST', pathAndQuery: '/graphql', jsonBody: gqlBody('abc') }
  const gql = extractFloorBooleanBaseAndStyle(
    'q',
    '/graphql',
    '/graphql',
    gqlEnv.jsonBody,
    gqlBody("abc' OR '1'='1"),
  )
  assert.deepEqual(gql, mint('abc', 'single_quote', 'json', 'body.variables.filter.q'))
  const gqlOut = writeFloorBooleanSlot(gqlEnv, gql!.slotPath!, "abc' AND '7'='7")
  assert.deepEqual(JSON.parse(gqlOut!.body!), gqlBody("abc' AND '7'='7"))

  const trpcPath = `/api/trpc/record.search?input=${encodeURIComponent(JSON.stringify({ json: { q: '42' } }))}`
  const none = undefined
  const trpc = extractFloorBooleanBaseAndStyle(
    'q',
    trpcPath,
    trpcPath,
    none,
    none,
    none,
    none,
    'GET',
  )
  assert.deepEqual(trpc, mint('42', 'numeric', 'query', 'query.input.json.q'))
  const trpcOut = writeFloorBooleanSlot(
    { method: 'GET', pathAndQuery: trpcPath },
    trpc!.slotPath!,
    '42 AND 1=1',
  )
  const input = new URL(trpcOut!.pathAndQuery, 'http://x.invalid').searchParams.get('input')
  assert.deepEqual(JSON.parse(input!), { json: { q: '42 AND 1=1' } })

  // JSON-RPC control members are never a boolean carrier slot.
  const rpcEnv = { method: 'POST', pathAndQuery: '/rpc', jsonBody: rpcCall('1') }
  assert.equal(writeFloorBooleanSlot(rpcEnv, 'body.method', 'x'), null)

  const mpReq = { textBody: multipartBody('7'), headers: MP_CT }
  assert.deepEqual(readFloorBooleanCarrier(mpReq, 'recordId'), {
    value: '7',
    carrier: 'form',
    slotPath: 'body.recordId',
  })
  const mpOut = writeFloorBooleanCarrier(mpReq, 'recordId', 'form', '7 AND 1=2')
  assert.equal(mpOut?.textBody, multipartBody('7 AND 1=2'))
  const formOut = writeFloorBooleanCarrier(
    { textBody: 'recordId=7&view=full' },
    'recordId',
    'form',
    "7' OR '1'='1",
  )
  const form = new URLSearchParams(formOut!.textBody)
  assert.deepEqual([form.get('recordId'), form.get('view')], ["7' OR '1'='1", 'full'])
})

test('boolean_or_timing floor recipe mints its operand into a nested GraphQL variables slot', async () => {
  const doc = 'query S($filter: F) { search(filter: $filter) { id } }'
  const body = (q: string) => ({ query: doc, variables: { filter: { q, limit: 5 } } })
  const sent: FloorRequestSpec[] = []
  let seq = 0
  const run = await runFloorRecipe(
    floorRecipe('boolean_or_timing', {
      origin: 'https://app.example.invalid',
      method: 'POST',
      pathAndQuery: '/graphql',
      vulnClass: 'sqli',
      param: 'q',
      mode: 'boolean',
      rounds: 2,
      controlJsonBody: body("kovo' AND '1'='1"),
      probeJsonBody: body("kovo' AND '1'='2"),
    }),
    {
      runId: 'run-6proto-floor',
      nextExchangeId: () => `fx-${++seq}`,
      request: spec => {
        sent.push(spec)
        const q = String(asObj(asObj(asObj(spec.jsonBody).variables).filter).q)
        return { status: 200, json: { data: { search: q.includes("'1'='2") ? [] : [{ id: 1 }] } } }
      },
    },
  )
  assert.equal(sent.length, 6, run.failure?.message ?? 'six boolean arms sent')
  for (const spec of sent) {
    const b = asObj(spec.jsonBody)
    const filter = asObj(asObj(b.variables).filter)
    assert.equal(b.query, doc, 'GraphQL document is never rewritten')
    assert.equal(filter.limit, 5, 'sibling variables are preserved')
    assert.ok(String(filter.q).startsWith('kovo'), `minted operand: ${String(filter.q)}`)
    assert.equal('q' in b, false, 'no top-level shadow key is injected')
  }
  const qOf = (i: number) => asObj(asObj(asObj(sent[i]!.jsonBody).variables).filter).q
  assert.equal(qOf(0), 'kovo', 'baseline arm carries the stripped operand')
  assert.ok(new Set([qOf(0), qOf(1), qOf(2)]).size === 3, 'true/false arms are host-minted')
  assert.notEqual(qOf(4), qOf(1), 'each round mints a fresh predicate pair')
})

interface ScriptCall {
  readonly target: unknown
  readonly opts: Record<string, unknown>
}

/** Executes a compiled script; `seal` stands in for the host capability broker returning `sealed`. */
async function runCompiledScript(
  script: string,
  stepJson: readonly unknown[],
  sealed: string,
): Promise<ScriptCall[]> {
  const fn = new Function(script.replace(/^export default\s+/, 'return '))() as (
    ctx: Record<string, unknown>,
  ) => Promise<unknown>
  const calls: ScriptCall[] = []
  const send = async (target: unknown, opts: Record<string, unknown> = {}) => {
    const json = stepJson[calls.length] ?? {}
    calls.push({ target, opts })
    return {
      exchangeId: `ex_${calls.length}`,
      status: 200,
      json,
      headers: {},
      body: JSON.stringify(json),
    }
  }
  await fn({
    nonce: 'qa_nonce',
    chain: () => ({
      control: send,
      step: send,
      seal: async () => sealed,
      stateTransition: () => undefined,
      edge: () => undefined,
      prove: async () => ({ reason: 'ok' }),
    }),
    result: (r: unknown) => r,
  })
  return calls
}

test('trace-proof binding rebinds non-REST entity slots (tRPC ?input=, GraphQL inline, multipart)', async () => {
  const ORIGIN = 'https://app.example.test'
  const step = (exchangeId: string, timestampMs: number) =>
    ({ exchangeId, origin: ORIGIN, persona: 'user-b', status: 200, timestampMs }) as const
  const list = {
    ...step('e1', 1),
    method: 'GET',
    pathAndQuery: '/api/records/mine',
    responseJson: { record: { recordId: ATTACKER_ID } },
  }
  const consumers = [
    { method: 'GET', pathAndQuery: `/api/trpc/record.get?input=${trpcInput(ATTACKER_ID)}` },
    { method: 'POST', pathAndQuery: '/graphql', requestJson: { query: gqlInlineDoc(ATTACKER_ID) } },
    {
      method: 'POST',
      pathAndQuery: '/records/upload',
      requestBody: multipartBody(ATTACKER_ID),
      requestHeaders: MP_CT,
    },
  ]
  const rebound = 'rec_a_"9\\x'
  const submission = {
    title: 'Cross-tenant record read',
    vulnClass: 'idor',
    attackerPersona: 'user-b',
  }
  for (const consumer of consumers) {
    const exchanges = [list, { ...step('e2', 2), ...consumer }]
    const out = compileTraceToKovoVerifyScript({
      submission: { ...submission, exchangeIds: ['e1', 'e2'] },
      exchanges,
      allowedPersonas: ['user-a', 'user-b'],
      runOrigin: ORIGIN,
    })
    assert.ok(out.script, `${consumer.pathAndQuery}: script compiled`)
    assert.ok(
      out.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2),
      `${consumer.pathAndQuery}: step-1 -> step-2 binding inferred`,
    )
    const calls = await runCompiledScript(out.script!, [{ record: { recordId: rebound } }], rebound)
    const last = calls[calls.length - 1]!
    const path = typeof last.target === 'string' ? last.target : String(asObj(last.target).path)
    const rawBody = last.opts.body
    if (consumer.method === 'GET') {
      const input = new URL(path, ORIGIN).searchParams.get('input')
      assert.deepEqual(JSON.parse(input!), { json: { recordId: rebound } })
    } else if (consumer.requestJson) {
      assert.equal(asObj(rawBody).query, gqlInlineDoc(JSON.stringify(rebound).slice(1, -1)))
    } else {
      assert.equal(rawBody, multipartBody(rebound))
    }
  }
})

type RecEx = NonNullable<
  ReturnType<NonNullable<Parameters<typeof executeProofPlan>[0]['getRecordedExchanges']>>
>[number]

/** Broker-style recorded exchange (JSON request/response) for the proof compiler's ledger. */
function recordedExchange(
  exchangeId: string,
  req: { origin: string; method: string; path: string; persona: string | null; body?: string },
  status: number,
  responseBody: string,
): RecEx {
  return {
    exchangeId,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.path,
    ...(req.persona ? { persona: req.persona } : {}),
    requestHeaders: JSON_CT,
    ...(req.body ? { requestBody: req.body, requestJson: JSON.parse(req.body) as unknown } : {}),
    status,
    responseHeaders: JSON_CT,
    responseBody,
    responseJson: JSON.parse(responseBody) as unknown,
    timestampMs: Date.now(),
  }
}

const mkPersona = (
  handle: string,
  tenantRef: string,
  secret: string,
  origin: string,
): ResolvedPersona => ({
  id: `p_${handle}`,
  handle,
  roleLabel: `owner (${tenantRef})`,
  tenantRef,
  privilege: 'owner',
  originAllowlist: [origin],
  authKind: 'bearer',
  headerName: 'Authorization',
  secret,
  canaryMarkers: [],
})

test('prove-hypothesis-compiler drives JSON-RPC / GraphQL / tRPC batch over loopback with a 0-FP clean twin', async () => {
  const protocols = [
    { path: '/rpc', key: 'POST /rpc#jsonrpc:record.get', probeBody: rpcCall('placeholder_rec_1') },
    {
      path: '/graphql',
      key: 'POST /graphql#gql:query:record',
      probeBody: { query: GQL_VARS_DOC, variables: { id: 'placeholder_rec_1' } },
    },
    {
      path: '/api/trpc/record.update?batch=1',
      key: 'POST /api/trpc/record.update',
      probeBody: { 0: { json: { recordId: 'placeholder_rec_1', note: 'qa' } } },
    },
  ]
  for (const vulnerable of [true, false]) {
    const app = await startLoopback(vulnerable)
    const personas = new Map<string, ResolvedPersona>([
      ['org_a_owner', mkPersona('org_a_owner', 'org-a', 'tok_a_qa', app.origin)],
      ['org_b_owner', mkPersona('org_b_owner', 'org-b', 'tok_b_qa', app.origin)],
    ])
    try {
      for (const proto of protocols) {
        const recorded: RecEx[] = []
        let seq = 0
        const transport: ProofCompilerTransport = async req => {
          const exchangeId = `ex_${++seq}`
          const token = req.principalId ? personas.get(req.principalId)?.secret : undefined
          const res = await fetch(`${app.origin}${req.path}`, {
            method: req.method,
            headers: { ...req.headers, ...(token ? { authorization: `Bearer ${token}` } : {}) },
            ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
          })
          const bodyText = await res.text()
          recorded.push(
            recordedExchange(
              exchangeId,
              { ...req, persona: req.principalId },
              res.status,
              bodyText,
            ),
          )
          const json = JSON.parse(bodyText) as unknown
          return { exchangeId, status: res.status, headers: JSON_CT, bodyText, json }
        }
        const factory: EntityFactoryLike = {
          async mintAndBind(persona, _kind, purpose, planId) {
            const tenant = persona === 'org_a_owner' ? 'org-a' : 'org-b'
            const id = `rec_mint_${tenant}_${++seq}`
            const canary = mintHostTenancyCanary(persona, 'victim_seed', 'run_6proto_loopback')
            const record = { id, tenant, title: canary }
            app.store.set(id, record)
            const createExchangeId = `ex_create_${seq}`
            const create = { origin: app.origin, method: 'POST', path: '/api/records', persona }
            const createBody = JSON.stringify({ title: canary })
            recorded.push(
              recordedExchange(
                createExchangeId,
                { ...create, body: createBody },
                200,
                JSON.stringify(record),
              ),
            )
            const handle = {
              entityId: id,
              entityKind: 'record',
              canary,
              createExchangeId,
              tenant,
              persona,
            }
            return {
              ok: true,
              handle: {
                ...handle,
                anchorExchangeId: createExchangeId,
                createHasEchoJson: true,
                purpose,
                scope: 'proof_plan',
                planId,
              },
              requests: 1,
            }
          },
          async harvestBaselinePair() {
            return { ok: false, reasonCode: 'unused' }
          },
        }
        const op = { origin: app.origin, method: 'POST', path: proto.path }
        const spec: ProveHypothesisSpec = {
          hypothesisId: `h_${proto.path}_${vulnerable ? 'vuln' : 'clean'}`,
          hypothesisClass: 'tenancy_read',
          attackerPersona: 'org_b_owner',
          victimPersona: 'org_a_owner',
          entityKind: 'record',
          target: op,
          recipe: { ...op, entityKind: 'record', source: 'explicit' },
        }
        const outcome = await executeProofPlan({
          spec,
          options: { headers: JSON_CT, probeBody: proto.probeBody },
          factory,
          registry: new RunCanaryRegistry('run_6proto_loopback'),
          transport,
          personas,
          getRecordedExchanges: () => recorded,
        })
        assert.equal(outcome.operationKey, proto.key, `${proto.path}: operation key`)
        assert.equal(
          outcome.confirmed,
          vulnerable,
          `${proto.path} (${vulnerable ? 'vulnerable' : 'clean twin'}): ${outcome.reason}`,
        )
      }
    } finally {
      await app.close()
    }
  }
})
