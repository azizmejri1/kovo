/**
 * Host-side boolean differential style ladder (`locatePlaceholderLeaf` + bounded 3-style candidate resolution)
 * and non-privileged persona preflight over the real verify RPC seam.
 *
 * Defensive QA verification only: every request arm uses host-minted symbolic placeholders
 * (`{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}`) and is evaluated through the untouched
 * `query_differential` confirmation kernel and `verifyReceipt` boolean rule.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import {
  booleanStyleLadderForEmbedding,
  locatePlaceholderLeaf,
  parseExplicitBooleanStyle,
  type BooleanPairResolution,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  BOOLEAN_STYLE_INVALID_HINT,
  normalizeBooleanStyleArg,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const FILTER_ROUTE = '/api/v1/accounts/1/contacts/filter'
const QUERY_ROUTE = '/api/v1/accounts/1/items'

const PERSONAS = {
  org_a_member: { secret: 'tok-sink-member', role: 'member (org-a)', privilege: 'member' },
  org_a_owner: { secret: 'tok-sink-owner', role: 'owner (org-a)', privilege: 'owner' },
  admin: { secret: 'tok-sink-admin', role: 'admin (org-a)', privilege: 'admin' },
  opaque_elevated: { secret: 'tok-sink-opaque', role: 'owner (org-a)', privilege: 'owner' },
} as const
type PersonaHandle = keyof typeof PERSONAS

type SinkMode =
  | 'json_single_quoted'
  | 'json_numeric_only'
  | 'query_numeric'
  | 'clean_twin'
  | 'all_5xx'
  | 'all_4xx'

const filterBody = (value: string) => ({
  payload: [
    { attribute_key: 'name', filter_operator: 'equal_to', values: [value], query_operator: null },
  ],
})

/** Parse the host-minted comparison suffix structurally (no raw exploit literals). */
function parseHostComparison(value: string): {
  kind: 'plain' | 'single_quote' | 'double_quote' | 'numeric'
  holds: boolean
} {
  const cleaned = value.trim().replace(/--$/, '').trim()
  const tokens = cleaned.split(/\s+/)
  if (tokens.length === 1) return { kind: 'plain', holds: true }
  const first = tokens[0] ?? ''
  const tail = tokens.at(-1) ?? ''
  const [lhs, rhs] = tail.split('=')
  const cleanLhs = (lhs ?? '').replace(/^['"]|['"]$/g, '')
  const cleanRhs = (rhs ?? '').replace(/^['"]|['"]$/g, '')
  const holds = Boolean(lhs && rhs && cleanLhs === cleanRhs)
  if (first.endsWith("'")) return { kind: 'single_quote', holds }
  if (first.endsWith('"')) return { kind: 'double_quote', holds }
  return { kind: 'numeric', holds }
}

const ROWS_PAYLOAD = {
  meta: { count: 2 },
  payload: [
    { id: 1, name: 'alpha' },
    { id: 2, name: 'beta' },
  ],
}
const EMPTY_PAYLOAD = { meta: { count: 0 }, payload: [] }

async function startSinkApp(mode: SinkMode) {
  let requests = 0
  const srv = createServer((req, res) => {
    requests += 1
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', chunk => {
      raw += chunk
    })
    req.on('end', () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const auth = req.headers.authorization ?? ''
      if (!Object.values(PERSONAS).some(p => auth === `Bearer ${p.secret}`)) {
        return send(401, { error: 'unauthenticated' })
      }
      const url = new URL(req.url ?? '/', 'http://x')
      let value = ''
      if (url.pathname === FILTER_ROUTE && req.method === 'POST') {
        try {
          const parsed = JSON.parse(raw) as { payload?: Array<{ values?: unknown[] }> }
          value = String(parsed.payload?.[0]?.values?.[0] ?? '')
        } catch {
          return send(400, { error: 'invalid_json' })
        }
      } else if (url.pathname === QUERY_ROUTE && req.method === 'GET') {
        value = url.searchParams.get('id') ?? ''
      } else {
        return send(404, { error: 'not_found' })
      }

      const parsed = parseHostComparison(value)
      if (mode === 'all_5xx') {
        return parsed.kind === 'plain' ? send(200, ROWS_PAYLOAD) : send(500, { error: 'syntax' })
      }
      if (mode === 'all_4xx') {
        return parsed.kind === 'plain'
          ? send(200, ROWS_PAYLOAD)
          : send(422, { error: 'validation_failed' })
      }
      if (mode === 'clean_twin') {
        return send(200, ROWS_PAYLOAD)
      }
      if (mode === 'json_single_quoted') {
        // Quoted interpolation rejects unquoted numeric predicates with 500, ignores double quotes, and evaluates single quotes.
        if (parsed.kind === 'numeric') return send(500, { error: 'type_cast_error' })
        if (parsed.kind === 'double_quote') return send(200, EMPTY_PAYLOAD)
        return send(200, parsed.holds ? ROWS_PAYLOAD : EMPTY_PAYLOAD)
      }
      if (mode === 'json_numeric_only' || mode === 'query_numeric') {
        if (parsed.kind === 'single_quote' || parsed.kind === 'double_quote') {
          return send(500, { error: 'invalid_integer' })
        }
        return send(200, parsed.holds ? ROWS_PAYLOAD : EMPTY_PAYLOAD)
      }
      return send(200, EMPTY_PAYLOAD)
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    requests: () => requests,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>(
    (Object.keys(PERSONAS) as PersonaHandle[]).map(handle => [
      handle,
      {
        id: `persona-${handle}`,
        handle,
        roleLabel: PERSONAS[handle].role,
        privilege: PERSONAS[handle].privilege,
        tenantRef: 'org-a',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: null,
        secret: PERSONAS[handle].secret,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
  }
}

type RpcResp = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcCall(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResp> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => {
          data += c
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data) as RpcResp)
          } catch (e) {
            reject(e)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function runDiff(mode: SinkMode, args: Record<string, unknown>) {
  const app = await startSinkApp(mode)
  const runId = `run-style-ladder-${mode}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, 'prove.differential', { mode: 'boolean', ...args })
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    let custody: { confirmed: boolean; reason: string }
    try {
      const out = dispatchNonAuthzCustody(
        queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId),
      )
      custody = { confirmed: out.confirmed, reason: out.reason }
    } catch (err) {
      custody = { confirmed: false, reason: err instanceof Error ? err.message : String(err) }
    }
    return {
      resp,
      out: resp.result ?? {},
      requests: app.requests(),
      stampedCount: stamped.length,
      custody,
    }
  } finally {
    await rpc.close()
    await app.close()
  }
}

describe('locatePlaceholderLeaf embedding inference (aligned with paramMapFromArmArgs)', () => {
  test('classifies json_array_element, json_string, json_key, path_query, and raw_body consistently', () => {
    assert.deepEqual(
      locatePlaceholderLeaf({
        method: 'POST',
        path: FILTER_ROUTE,
        json: filterBody('{{boolTrue}}'),
      }),
      { path: 'body:payload[0].values[0]', embedding: 'json_array_element' },
    )
    assert.deepEqual(
      locatePlaceholderLeaf({
        method: 'POST',
        path: '/api/search',
        json: { filter: { q: '{{boolTrue}}' } },
      }),
      { path: 'body:filter.q', embedding: 'json_string' },
    )
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: { '{{boolTrue}}': 'v' } }),
      { path: 'body:{{boolTrue}}', embedding: 'json_key' },
    )
    assert.deepEqual(locatePlaceholderLeaf(`${QUERY_ROUTE}?id={{boolTrue}}`), {
      path: 'id',
      embedding: 'path_query',
    })
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/raw', body: 'q={{boolTrue}}' }),
      {
        path: 'body:q',
        embedding: 'raw_body',
      },
    )
    assert.deepEqual(booleanStyleLadderForEmbedding('json_array_element'), [
      'single_quote',
      'double_quote',
      'numeric',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('json_string'), [
      'single_quote',
      'double_quote',
      'numeric',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('path_query'), [
      'numeric',
      'single_quote',
      'double_quote',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('raw_body'), [
      'numeric',
      'single_quote',
      'double_quote',
    ])
  })

  test('walks deeply nested JSON keys and array indexes >= 16 without depth/index clipping', () => {
    let deep: Record<string, unknown> = { '{{boolTrue}}': 'v' }
    for (let i = 0; i < 12; i += 1) deep = { [`n${i}`]: deep }
    const deepLeaf = locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: deep })
    assert.equal(deepLeaf?.embedding, 'json_key')
    assert.ok(String(deepLeaf?.path).endsWith('.n0.{{boolTrue}}'), String(deepLeaf?.path))
    assert.equal(String(deepLeaf?.path).split('.').length, 13)

    const wide = Array.from({ length: 24 }, (_, i) => (i === 20 ? { '{{boolTrue}}': 1 } : { k: i }))
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: { rows: wide } }),
      {
        path: 'body:rows[20].{{boolTrue}}',
        embedding: 'json_key',
      },
    )
  })
})

describe('parseExplicitBooleanStyle strict validation', () => {
  test('accepts exact styles and shorthand aliases; omitted/empty runs the ladder', () => {
    assert.deepEqual(parseExplicitBooleanStyle(undefined), { ok: true, style: null })
    assert.deepEqual(parseExplicitBooleanStyle('  '), { ok: true, style: null })
    assert.deepEqual(parseExplicitBooleanStyle('numeric'), { ok: true, style: 'numeric' })
    assert.deepEqual(parseExplicitBooleanStyle(' Single_Quote '), {
      ok: true,
      style: 'single_quote',
    })
    assert.deepEqual(parseExplicitBooleanStyle('double'), { ok: true, style: 'double_quote' })
  })

  test('unrecognized booleanStyle fails closed naming the valid styles (never coerces to numeric)', () => {
    for (const raw of ['bogus_style', 'toString', 'constructor', 7]) {
      const parsed = parseExplicitBooleanStyle(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (parsed.ok) continue
      for (const valid of ['numeric', 'single_quote', 'double_quote']) {
        assert.ok(parsed.reason.includes(valid), parsed.reason)
      }
    }
  })

  test('prove.differential rejects booleanStyle "bogus_style" with zero traffic and claims: []', async () => {
    const { resp, out, requests, stampedCount, custody } = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      booleanStyle: 'bogus_style',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(resp.ok, true)
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'boolean_style_invalid')
    assert.deepEqual(out.missingEvidence, ['valid_boolean_style'])
    assert.deepEqual(out.claims, [])
    const reason = String((out.stats as Record<string, unknown>).reason)
    assert.match(reason, /Omit booleanStyle/)
    assert.match(reason, /'numeric' \| 'single_quote' \| 'double_quote'/)
    assert.equal(requests, 0)
    assert.equal(stampedCount, 0)
    assert.equal(custody.confirmed, false)
  })
})

describe('normalizeBooleanStyleArg LLM synonym folding', () => {
  test('obvious synonyms fold to canonical styles', () => {
    const cases: Array<[unknown, string | null]> = [
      ['string', 'single_quote'],
      [' String ', 'single_quote'],
      ['single', 'single_quote'],
      ['single-quote', 'single_quote'],
      ['Single Quote', 'single_quote'],
      ['double', 'double_quote'],
      ['double-quote', 'double_quote'],
      ['number', 'numeric'],
      ['int', 'numeric'],
      ['INTEGER', 'numeric'],
      ['numeric', 'numeric'],
      [undefined, null],
      [null, null],
    ]
    for (const [raw, style] of cases) {
      assert.deepEqual(normalizeBooleanStyleArg(raw), { ok: true, style }, String(raw))
    }
  })

  test('unrecognized values and non-strings fail closed with the actionable hint', () => {
    for (const raw of ['bogus', 'arbitrary', 'toString', 'constructor', '__proto__', 7, true, {}]) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (parsed.ok) continue
      assert.ok(parsed.reason.includes(BOOLEAN_STYLE_INVALID_HINT), parsed.reason)
      assert.match(parsed.reason, /Omit booleanStyle/)
    }
  })

  test('prove.differential accepts booleanStyle "string" as single_quote (no boolean_style_invalid)', async () => {
    const { out } = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      booleanStyle: 'string',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.notEqual(out.rejectedBy, 'boolean_style_invalid')
    assert.equal((out.stats as Record<string, unknown>).rounds, 3)
    assert.equal((out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed, true)
  })

  test('prove.differential rejects booleanStyle "arbitrary" with the omit hint and zero traffic', async () => {
    const { out, requests } = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      booleanStyle: 'arbitrary',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'boolean_style_invalid')
    assert.ok(
      String((out.stats as Record<string, unknown>).reason).includes(BOOLEAN_STYLE_INVALID_HINT),
    )
    assert.equal(requests, 0)
  })
})

describe('ctx.prove.booleanDiff bounded style ladder + non-privileged persona preflight', () => {
  test('TP: JSON-array quoted sink resolves single_quote without explicit booleanStyle, completes 3 rounds, and confirms', async () => {
    const { resp, out, stampedCount } = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(resp.ok, true, resp.error ?? '')
    const res = out.booleanPairResolution as BooleanPairResolution | undefined
    assert.equal(res?.style, 'single_quote')
    assert.equal(res?.persona, 'org_a_member')
    assert.equal(
      res?.candidateMatrix.length,
      1,
      'single_quote tried first and resolved immediately',
    )
    assert.equal(res?.candidateMatrix[0]?.outcome, 'resolved')
    assert.equal((out.controlIds as string[]).length, 3)
    assert.equal((out.variantIds as string[]).length, 3)
    assert.equal((out.baselineIds as string[]).length, 3)
    assert.equal((out.claims as unknown[]).length, 1)
    assert.equal(stampedCount, 9, '3 host-stamped baseline/true/false rounds recorded')
    assert.equal((out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed, true)
  })

  test('TP: numeric unquoted sink resolves numeric on both path_query and JSON-array sinks and confirms', async () => {
    const queryRun = await runDiff('query_numeric', {
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: `${QUERY_ROUTE}?id={{boolBase}}`,
      control: `${QUERY_ROUTE}?id={{boolTrue}}`,
      variant: `${QUERY_ROUTE}?id={{boolFalse}}`,
    })
    assert.equal(queryRun.resp.ok, true, queryRun.resp.error ?? '')
    const qRes = queryRun.out.booleanPairResolution as BooleanPairResolution | undefined
    assert.equal(qRes?.style, 'numeric')
    assert.equal(qRes?.candidateMatrix.length, 1)
    assert.equal((queryRun.out.claims as unknown[]).length, 1)
    assert.equal(queryRun.custody.confirmed, true, queryRun.custody.reason)

    // JSON-array numeric sink tries single_quote (500) -> double_quote (500) -> numeric (200, resolves!)
    const jsonNum = await runDiff('json_numeric_only', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(jsonNum.resp.ok, true, jsonNum.resp.error ?? '')
    const jRes = jsonNum.out.booleanPairResolution as BooleanPairResolution | undefined
    assert.equal(jRes?.style, 'numeric')
    assert.deepEqual(
      jRes?.candidateMatrix.map(c => [c.style, c.outcome]),
      [
        ['single_quote', 'server_error'],
        ['double_quote', 'server_error'],
        ['numeric', 'resolved'],
      ],
    )
    assert.equal((jsonNum.out.controlIds as string[]).length, 3)
    assert.equal((jsonNum.out.claims as unknown[]).length, 1)
    assert.equal(
      jsonNum.stampedCount,
      9,
      'only the winning numeric style rounds are stamped in host custody (failed candidates stay unstamped)',
    )
    assert.equal(
      (jsonNum.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
      true,
      'query_differential kernel confirms the winning numeric JSON-array differential',
    )
  })

  test('0 FP: clean twin returning identical rows across all 3 styles rejects fail-closed with claims: []', async () => {
    const { resp, out, stampedCount, custody } = await runDiff('clean_twin', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(resp.ok, true, resp.error ?? '')
    assert.equal(out.ok, false)
    assert.equal(out.confirmed, false)
    assert.deepEqual(out.claims, [])
    assert.equal(out.claim, undefined)
    assert.equal(out.rejectedBy, 'boolean_pair_style_unresolved')
    assert.ok((out.missingEvidence as string[]).includes('boolean_pair_style_unresolved'))
    const res = out.booleanPairResolution as BooleanPairResolution | undefined
    assert.equal(res?.style, null)
    assert.equal(res?.candidateMatrix.length, 3)
    assert.ok(res?.candidateMatrix.every(c => c.outcome === 'no_separation'))
    assert.equal(stampedCount, 0)
    assert.equal(custody.confirmed, false)
  })

  test('0 FP: all styles 5xx or 4xx return claims: [] with typed error tokens and scrubbed candidateMatrix (never partial control_variant_rounds)', async () => {
    const err5xx = await runDiff('all_5xx', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(err5xx.resp.ok, true)
    assert.equal(err5xx.out.ok, false)
    assert.equal(err5xx.out.confirmed, false)
    assert.deepEqual(err5xx.out.claims, [])
    assert.equal(err5xx.out.claim, undefined)
    assert.equal(err5xx.out.rejectedBy, 'arm_server_error')
    assert.ok((err5xx.out.missingEvidence as string[]).includes('arm_server_error'))
    assert.ok((err5xx.out.missingEvidence as string[]).includes('boolean_pair_style_unresolved'))
    assert.equal(err5xx.stampedCount, 0)
    assert.equal(err5xx.custody.confirmed, false)
    const m5 = (err5xx.out.booleanPairResolution as BooleanPairResolution | undefined)
      ?.candidateMatrix
    assert.equal(m5?.length, 3)
    assert.ok(m5?.every(c => c.outcome === 'server_error'))

    const err4xx = await runDiff('all_4xx', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(err4xx.resp.ok, true)
    assert.equal(err4xx.out.ok, false)
    assert.deepEqual(err4xx.out.claims, [])
    assert.equal(err4xx.out.rejectedBy, 'arm_client_error')
    assert.ok((err4xx.out.missingEvidence as string[]).includes('arm_client_error'))
    assert.ok((err4xx.out.missingEvidence as string[]).includes('boolean_pair_style_unresolved'))
    assert.equal(err4xx.custody.confirmed, false)
  })

  test('0 FP: explicit booleanStyle is honored strictly without falling back to other styles', async () => {
    const { resp, out, requests, custody } = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'org_a_member',
      booleanBase: '10',
      booleanStyle: 'numeric',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(resp.ok, true)
    assert.equal(out.ok, false)
    assert.equal(out.rejectedBy, 'arm_server_error')
    assert.deepEqual(out.claims, [])
    assert.ok(requests <= 3, `explicit numeric style did not fall back (sent ${requests})`)
    assert.equal(custody.confirmed, false)
  })

  test('privileged personas (org_a_owner, admin, and opaque owner grant) fail fast with zero minted claims', async () => {
    for (const handle of ['org_a_owner', 'admin'] as const) {
      const { resp, out, requests, stampedCount, custody } = await runDiff('json_single_quoted', {
        method: 'POST',
        path: FILTER_ROUTE,
        persona: handle,
        vulnClass: 'sqli_boolean',
        booleanBase: '10',
        baseline: { json: filterBody('{{boolBase}}') },
        control: { json: filterBody('{{boolTrue}}') },
        variant: { json: filterBody('{{boolFalse}}') },
      })
      assert.equal(resp.ok, true)
      assert.equal(out.ok, false)
      assert.equal(out.confirmed, false)
      assert.deepEqual(out.claims, [])
      assert.equal(out.rejectedBy, 'boolean_privileged_persona_forbidden')
      assert.deepEqual(out.missingEvidence, ['non_privileged_persona'])
      assert.ok(String(out.hint).includes('org_a_member'), String(out.hint))
      assert.ok(String(out.hint).includes('anon'), String(out.hint))
      assert.equal(requests, 0, `${handle}: preflight sends zero traffic`)
      assert.equal(stampedCount, 0)
      assert.equal(custody.confirmed, false)
    }

    // Opaque handle whose grant carries `privilege: "owner"` is also caught on first exchange with zero stamped claims.
    const opaque = await runDiff('json_single_quoted', {
      method: 'POST',
      path: FILTER_ROUTE,
      persona: 'opaque_elevated',
      vulnClass: 'sqli_boolean',
      booleanBase: '10',
      baseline: { json: filterBody('{{boolBase}}') },
      control: { json: filterBody('{{boolTrue}}') },
      variant: { json: filterBody('{{boolFalse}}') },
    })
    assert.equal(opaque.resp.ok, true)
    assert.equal(opaque.out.ok, false)
    assert.equal(opaque.out.confirmed, false)
    assert.deepEqual(opaque.out.claims, [])
    assert.equal(opaque.out.rejectedBy, 'boolean_privileged_persona_forbidden')
    assert.deepEqual(opaque.out.missingEvidence, ['non_privileged_persona'])
    assert.equal(opaque.stampedCount, 0)
    assert.equal(opaque.custody.confirmed, false)
  })
})
