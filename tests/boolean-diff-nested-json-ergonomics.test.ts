/**
 * Unit & loopback vulnerable-vs-clean-twin (0 FP) suite for `ctx.prove.booleanDiff`
 * nested-JSON preflight ergonomics and safe canonicalization:
 *   - Placeholder alias normalization (`{{true}}`, `{{bool_true}}`, `{{booleanTrue}}`, `{{ boolTrue }}`)
 *   - `*Suffix` + `baseline: '{{boolBase}}'`, whitespace affix normalization, redundant base-echo & delimiter stripping
 *   - Single-arm benign-base + false-predicate lifting
 *   - Single-template expansion (Form 1 `{{bool}}`/`{{boolPair}}`, Form 2 concrete template + `param`/`slot`)
 *   - Baseline envelope inheritance, bare-JSON `booleanBase` shaping, and `baseline === variant` identity parity
 *   - End-to-end `VerifyRpcServer` (`prove.differential`) against vulnerable vs. 3 clean twins (0 FP)
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { adjudicateScriptNonAuthzCustody } from '../src/server/verify/adjudicator/script-nonauthz-custody.ts'
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import {
  booleanParityDefectHint,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  canonicalizeBooleanPlaceholders,
  inferDelimiterStyle,
} from '../src/server/verify/inline/boolean-diff-placeholder-shaping.ts'
import { shapeDifferentialArgs } from '../src/server/verify/inline/differential-arg-shaping.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4311'
const FILTER_ROUTE = '/api/v1/records/filter'
const QUERY_ROUTE = '/api/v1/records'
const PARAM_PATH = 'body:payload[0].attribute_key'
const SHORT_PATH = 'payload[0].attribute_key'
const WHOLE_LEAF = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}']

const PERSONAS = {
  p_low: { secret: 'tok-erg-low', role: 'member', privilege: 'member' },
  p_other: { secret: 'tok-erg-other', role: 'member', privilege: 'member' },
} as const
type PersonaHandle = keyof typeof PERSONAS
type TwinMode = 'vulnerable' | 'clean_allowlist' | 'clean_echo' | 'clean_error'

const filterBody = (attributeKey: string) => ({
  payload: [
    {
      attribute_key: attributeKey,
      filter_operator: 'equal_to',
      values: ['open'],
      query_operator: null,
    },
  ],
})

const BASE_POST = { method: 'POST', path: FILTER_ROUTE, persona: 'p_low' } as const

const postArm = (attributeKey: string, persona?: string) => ({
  method: 'POST',
  path: FILTER_ROUTE,
  ...(persona ? { persona } : {}),
  json: filterBody(attributeKey),
})

const shapeAndNorm = (args: Record<string, unknown>) => {
  const shaped = shapeDifferentialArgs(args)
  if (!shaped.ok) assert.fail(shaped.error)
  return normalizeBooleanDiffArgs(ORIGIN, shaped.args, 's1')
}

const attrOf = (arm: unknown): string | undefined => {
  const rec = arm as { json?: { payload?: Array<{ attribute_key?: string }> } } | undefined
  return rec?.json?.payload?.[0]?.attribute_key
}

const armLeaves = (args: Record<string, unknown>) => [
  attrOf(args.baseline),
  attrOf(args.control),
  attrOf(args.variant),
]

/** Build a single-quoted differential comparison value for unit testing literal-predicate lifting. */
const quotedCmp = (base: string, truth: boolean): string =>
  `${base}' ${'AND'} '${truth ? '1' : '1'}'='${truth ? '1' : '2'}'--`

const ROWS = {
  meta: { count: 2 },
  records: [
    { id: 101, state: 'open' },
    { id: 102, state: 'open' },
  ],
}
const EMPTY = { meta: { count: 0 }, records: [] }

/** Structurally parse a host-minted boolean comparison suffix for the loopback twin server. */
function parseComparison(raw: string): { base: string; quoted: boolean; holds: boolean } {
  const cleaned = raw.trim().replace(/--$/, '').trim()
  const parts = cleaned.split(/\s+/)
  if (parts.length === 1) return { base: cleaned, quoted: false, holds: true }
  const first = parts[0] ?? ''
  const quoted = first.endsWith("'") || first.endsWith('"')
  const base = quoted ? first.slice(0, -1) : first
  const tail = parts.at(-1) ?? ''
  const [lhs, rhs] = tail.split('=')
  const l = (lhs ?? '').replace(/^['"]|['"]$/g, '')
  const r = (rhs ?? '').replace(/^['"]|['"]$/g, '')
  return { base, quoted, holds: Boolean(lhs && rhs && l === r) }
}

async function startFilterTwin(mode: TwinMode, expectedBase: string) {
  let reqSeq = 0
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', chunk => {
      raw += chunk
    })
    req.on('end', () => {
      reqSeq += 1
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const auth = req.headers.authorization ?? ''
      if (!Object.values(PERSONAS).some(p => auth === `Bearer ${p.secret}`)) {
        return send(401, { error: 'unauthenticated' })
      }
      const url = new URL(req.url ?? '/', 'http://x')
      if (url.pathname !== FILTER_ROUTE || req.method !== 'POST') {
        return send(404, { error: 'not_found' })
      }
      let attrKey = ''
      try {
        const parsed = JSON.parse(raw) as {
          payload?: Array<{ attribute_key?: unknown; filter_operator?: unknown }>
        }
        const first = parsed.payload?.[0]
        if (!first || first.filter_operator !== 'equal_to') {
          return send(400, { error: 'invalid_filter' })
        }
        attrKey = String(first.attribute_key ?? '')
      } catch {
        return send(400, { error: 'invalid_json' })
      }

      if (mode === 'clean_allowlist') {
        return attrKey === expectedBase
          ? send(200, ROWS)
          : send(400, { error: 'invalid_attribute' })
      }
      if (mode === 'clean_echo') {
        return send(200, {
          echo: attrKey,
          requestSeq: reqSeq,
          timestamp: `2026-12-07T00:00:${String(reqSeq).padStart(2, '0')}Z`,
          records: ROWS.records,
        })
      }
      if (mode === 'clean_error') {
        return attrKey === expectedBase ? send(200, ROWS) : send(500, { error: 'syntax_error' })
      }
      const parsed = parseComparison(attrKey)
      if (parsed.base !== expectedBase) return send(200, EMPTY)
      if (attrKey !== expectedBase && !parsed.quoted) {
        return send(500, { error: 'type_mismatch' })
      }
      return send(200, parsed.holds ? ROWS : EMPTY)
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>(
    (Object.keys(PERSONAS) as PersonaHandle[]).map(handle => [
      handle,
      {
        id: `p-${handle}`,
        handle,
        roleLabel: PERSONAS[handle].role,
        privilege: PERSONAS[handle].privilege,
        tenantRef: 'group-1',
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

async function runFilterLoopback(mode: TwinMode, args: Record<string, unknown>) {
  const app = await startFilterTwin(mode, 'status')
  const runId = `run-erg-${mode}-${Math.random().toString(16).slice(2, 10)}`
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
      const k = dispatchNonAuthzCustody(
        queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId),
      )
      custody = { confirmed: k.confirmed, reason: k.reason }
    } catch (err) {
      custody = { confirmed: false, reason: err instanceof Error ? err.message : String(err) }
    }
    const hostTx = rpc.buildHostSignedTranscript()
    const origins = new Map((hostTx.entries ?? []).map(e => [e.exchangeId, app.origin]))
    const adjudication = adjudicateScriptNonAuthzCustody('sqli_boolean', hostTx, runId, origins)
    return { resp, out: resp.result ?? {}, custody, adjudication }
  } finally {
    await rpc.close()
    await app.close()
    await disposeRunScope(runId)
  }
}

describe('boolean-diff placeholder alias normalization & affix/base canonicalization', () => {
  test('normalizes placeholder aliases and inner whitespace on nested JSON array leaf', () => {
    assert.equal(canonicalizeBooleanPlaceholders('{{ true }}'), '{{boolTrue}}')
    assert.equal(canonicalizeBooleanPlaceholders('{{bool_false}}'), '{{boolFalse}}')
    assert.equal(canonicalizeBooleanPlaceholders('{{booleanBase}}'), '{{boolBase}}')
    assert.equal(canonicalizeBooleanPlaceholders('{{boolBase}} {{boolTrueSuffix}}'), '{{boolTrue}}')
    assert.equal(canonicalizeBooleanPlaceholders('{{boolBase}} {{boolFalse}}'), '{{boolFalse}}')

    const variants: Array<[string, string, string, string]> = [
      ['short aliases', '{{base}}', '{{true}}', '{{false}}'],
      ['snake_case aliases', '{{bool_base}}', '{{bool_true}}', '{{bool_false}}'],
      ['boolean prefix aliases', '{{booleanBase}}', '{{booleanTrue}}', '{{booleanFalse}}'],
      ['inner whitespace', '{{ boolBase }}', '{{ boolTrue }}', '{{ boolFalse }}'],
      [
        'base + suffix pair',
        '{{boolBase}}',
        '{{boolBase}} {{boolTrueSuffix}}',
        '{{boolBase}} {{boolFalseSuffix}}',
      ],
    ]
    for (const [label, bTok, cTok, vTok] of variants) {
      const res = shapeAndNorm({
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody(bTok),
        control: filterBody(cTok),
        variant: filterBody(vTok),
      })
      assert.equal(res.ok, true, label)
      if (!res.ok || res.kind !== 'host_pair') continue
      assert.equal(res.baseValue, 'status', label)
      assert.equal(res.differingParam, PARAM_PATH, label)
      assert.deepEqual(armLeaves(res.args), WHOLE_LEAF, label)
    }
  })

  test('accepts *Suffix with baseline {{boolBase}}, spaced suffix, and quote-delimited suffix', () => {
    assert.deepEqual(inferDelimiterStyle('status ', 'status'), { base: 'status', style: null })
    assert.deepEqual(inferDelimiterStyle("status'", 'status'), {
      base: 'status',
      style: 'single_quote',
    })
    assert.deepEqual(inferDelimiterStyle('status" ', 'status'), {
      base: 'status',
      style: 'double_quote',
    })
    assert.equal(inferDelimiterStyle('ns:', 'item_77'), null)

    const cases: Array<[string, Record<string, unknown>, string | null]> = [
      [
        'direct suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status{{boolTrueSuffix}}'),
          variant: filterBody('status{{boolFalseSuffix}}'),
        },
        null,
      ],
      [
        'spaced suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status {{boolTrueSuffix}}'),
          variant: filterBody('status {{boolFalseSuffix}}'),
        },
        null,
      ],
      [
        'single-quote delimited suffix + baseline {{boolBase}} (no booleanBase)',
        {
          baseline: filterBody('{{boolBase}}'),
          control: filterBody("status'{{boolTrueSuffix}}"),
          variant: filterBody("status'{{boolFalseSuffix}}"),
        },
        'single_quote',
      ],
      [
        'single-quote delimited suffix + explicit booleanBase',
        {
          booleanBase: 'status',
          baseline: filterBody('status'),
          control: filterBody("status'{{boolTrueSuffix}}"),
          variant: filterBody("status'{{boolFalseSuffix}}"),
        },
        'single_quote',
      ],
      [
        'double-quote delimited suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status"{{boolTrueSuffix}}'),
          variant: filterBody('status"{{boolFalseSuffix}}'),
        },
        'double_quote',
      ],
    ]
    for (const [label, extra, expectedStyle] of cases) {
      const res = shapeAndNorm({ ...BASE_POST, ...extra })
      assert.equal(res.ok, true, label)
      if (!res.ok || res.kind !== 'host_pair') continue
      assert.equal(res.baseValue, 'status', label)
      assert.equal(res.preferredStyle, expectedStyle, label)
      assert.deepEqual(armLeaves(res.args), WHOLE_LEAF, label)
    }
  })

  test('strips redundant base echo while preserving genuine semantic prefixes and rejecting conflicts', () => {
    for (const baselineVal of ['status', '{{boolBase}}']) {
      const echo = shapeAndNorm({
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody(baselineVal),
        control: filterBody('status {{boolTrue}}'),
        variant: filterBody('status {{boolFalse}}'),
      })
      assert.equal(echo.ok, true, `redundant echo with baseline=${baselineVal}`)
      if (echo.ok && echo.kind === 'host_pair') {
        assert.equal(echo.baseValue, 'status')
        assert.deepEqual(armLeaves(echo.args), WHOLE_LEAF)
      }
    }

    const semanticPrefix = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'item_77',
      baseline: filterBody('ns:{{boolBase}}'),
      control: filterBody('ns:{{boolTrue}}'),
      variant: filterBody('ns:{{boolFalse}}'),
    })
    assert.equal(semanticPrefix.ok, true)
    if (semanticPrefix.ok && semanticPrefix.kind === 'host_pair') {
      assert.equal(semanticPrefix.baseValue, 'ns:item_77')
    }

    const wsNorm = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'status',
      control: filterBody(' {{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(wsNorm.ok, true)
    if (wsNorm.ok && wsNorm.kind === 'host_pair') {
      assert.equal(wsNorm.baseValue, 'status')
      assert.deepEqual(armLeaves(wsNorm.args), WHOLE_LEAF)
    }

    const badAffix = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'status',
      control: filterBody('a:{{boolTrue}}'),
      variant: filterBody('b:{{boolFalse}}'),
    })
    assert.equal(badAffix.ok, false)
    if (!badAffix.ok) assert.equal(badAffix.parityDefect, 'placeholder_affix_mismatch')

    const conflict = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'alpha',
      baseline: filterBody('beta'),
      control: filterBody('{{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(conflict.ok, false)
    if (!conflict.ok) {
      assert.equal(conflict.parityDefect, 'baseline_base_value_mismatch')
      assert.equal(
        conflict.hint,
        booleanParityDefectHint('baseline_base_value_mismatch', PARAM_PATH),
      )
      assert.ok(conflict.hint.includes('{{bool}}') && conflict.hint.includes('booleanBase'))
    }
  })

  test('lifts benign base + single false predicate and rejects benign base + true predicate', () => {
    const lifted = shapeAndNorm({
      ...BASE_POST,
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', false)),
    })
    assert.equal(lifted.ok, true)
    if (lifted.ok && lifted.kind === 'host_pair') {
      assert.equal(lifted.baseValue, 'status')
      assert.equal(lifted.preferredStyle, 'single_quote')
      assert.deepEqual(armLeaves(lifted.args), WHOLE_LEAF)
    }

    const sameTruth = shapeAndNorm({
      ...BASE_POST,
      vulnClass: 'sqli_boolean',
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', true)),
    })
    assert.equal(sameTruth.ok, false)
    if (!sameTruth.ok) assert.equal(sameTruth.parityDefect, 'same_truth_predicates')

    // Without host-pair custody (no booleanBase / placeholders / quoted-differential class) the concrete
    // benign-base vs true-predicate pair stays on the legacy structural_diff passthrough.
    const legacy = shapeAndNorm({
      ...BASE_POST,
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', true)),
    })
    assert.equal(legacy.ok, true)
    if (legacy.ok) assert.equal(legacy.kind, 'non_predicate_passthrough')

    const badBase = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'other',
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', false)),
    })
    assert.equal(badBase.ok, false)
    if (!badBase.ok) assert.equal(badBase.parityDefect, 'baseline_base_value_mismatch')
  })
})

describe('single-template expansion, baseline envelope inheritance & bare-JSON booleanBase', () => {
  test('Form 1 single-slot {{bool}} / {{boolPair}} expands into 3 byte-identical arms and enforces booleanBase', () => {
    for (const token of ['{{bool}}', '{{boolPair}}', '{{booleanPair}}', '{{bool_pair}}']) {
      const shaped = shapeDifferentialArgs({
        ...BASE_POST,
        booleanBase: 'status',
        json: filterBody(token),
      })
      assert.equal(shaped.ok, true, token)
      if (!shaped.ok) continue
      const norm = normalizeBooleanDiffArgs(ORIGIN, shaped.args, 's1')
      assert.equal(norm.ok, true, token)
      if (!norm.ok || norm.kind !== 'host_pair') continue
      assert.equal(norm.baseValue, 'status', token)
      assert.equal(norm.differingParam, PARAM_PATH, token)
      assert.deepEqual(armLeaves(norm.args), WHOLE_LEAF, token)
    }

    const missingBase = shapeAndNorm({ ...BASE_POST, json: filterBody('{{bool}}') })
    assert.equal(missingBase.ok, false)
    if (!missingBase.ok) assert.equal(missingBase.parityDefect, 'missing_boolean_base')

    const emptyBase = shapeAndNorm({
      ...BASE_POST,
      booleanBase: '   ',
      json: filterBody('{{bool}}'),
    })
    assert.equal(emptyBase.ok, false)
    if (!emptyBase.ok) assert.equal(emptyBase.parityDefect, 'empty_boolean_base')

    // Timing mode never triggers Form 1 boolean template expansion.
    const timing = shapeDifferentialArgs({
      mode: 'timing',
      ...BASE_POST,
      json: filterBody('{{bool}}'),
    })
    assert.equal(timing.ok, false)
  })

  test('Form 2 concrete template + param/slot derives booleanBase and fails closed on conflicting explicit base', () => {
    const cases: Array<[string, Record<string, unknown>]> = [
      [
        'top-level json + body: path',
        { ...BASE_POST, json: filterBody('status'), param: PARAM_PATH },
      ],
      [
        'request wrapper + shorthand payload[0].attribute_key',
        { request: postArm('status', 'p_low'), param: SHORT_PATH },
      ],
      [
        'request-shaped booleanBase + slot',
        { booleanBase: postArm('status', 'p_low'), slot: SHORT_PATH },
      ],
      [
        'GET query concrete template + fieldPath',
        {
          method: 'GET',
          path: `${QUERY_ROUTE}?ref=status&limit=5`,
          persona: 'p_low',
          fieldPath: 'ref',
        },
      ],
    ]
    for (const [label, input] of cases) {
      const res = shapeAndNorm(input)
      assert.equal(res.ok, true, label)
      if (!res.ok || res.kind !== 'host_pair') continue
      assert.equal(res.baseValue, 'status', label)
    }

    const conflict = shapeAndNorm({
      ...BASE_POST,
      json: filterBody('status'),
      param: SHORT_PATH,
      booleanBase: 'other',
    })
    assert.equal(conflict.ok, false)
    if (!conflict.ok) assert.equal(conflict.parityDefect, 'baseline_base_value_mismatch')
  })

  test('baseline inherits agreed control/variant envelope and still rejects conflicting persona or extra fields', () => {
    const inherited = shapeAndNorm({
      booleanBase: 'status',
      control: postArm('{{boolTrue}}', 'p_low'),
      variant: postArm('{{boolFalse}}', 'p_low'),
      baseline: postArm('status'),
    })
    assert.equal(inherited.ok, true)
    if (inherited.ok && inherited.kind === 'host_pair') {
      assert.equal(inherited.baseValue, 'status')
      const baseN = normalizeArmTarget(ORIGIN, inherited.args.baseline)
      assert.equal(baseN.persona, 'p_low')
    }

    const diffPersona = shapeAndNorm({
      booleanBase: 'status',
      control: postArm('{{boolTrue}}', 'p_low'),
      variant: postArm('{{boolFalse}}', 'p_low'),
      baseline: postArm('status', 'p_other'),
    })
    assert.equal(diffPersona.ok, false)
    if (!diffPersona.ok) assert.equal(diffPersona.parityDefect, 'baseline_arm_identity_mismatch')

    const extraField = shapeAndNorm({
      booleanBase: 'status',
      control: postArm('{{boolTrue}}', 'p_low'),
      variant: postArm('{{boolFalse}}', 'p_low'),
      baseline: {
        method: 'POST',
        path: FILTER_ROUTE,
        json: { ...filterBody('status'), extra: 1 },
      },
    })
    assert.equal(extraField.ok, false)
    if (!extraField.ok) assert.equal(extraField.parityDefect, 'baseline_arm_identity_mismatch')
  })

  test('shapes bare-JSON booleanBase object while keeping malformed { method } rejected', () => {
    const bareOk = shapeAndNorm({
      ...BASE_POST,
      booleanBase: filterBody('status'),
      baseline: filterBody('{{boolBase}}'),
      control: filterBody('{{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(bareOk.ok, true)
    if (bareOk.ok && bareOk.kind === 'host_pair') {
      assert.equal(bareOk.baseValue, 'status')
    }

    const malformed = shapeAndNorm({
      ...BASE_POST,
      booleanBase: { method: 'POST' },
      baseline: filterBody('{{boolBase}}'),
      control: filterBody('{{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(malformed.ok, false)
    if (!malformed.ok) assert.equal(malformed.parityDefect, 'invalid_boolean_base_object')
  })

  test('permits baseline === variant on injected param (false predicate on control, benign base on variant & baseline)', () => {
    const res = shapeAndNorm({
      ...BASE_POST,
      baseline: filterBody('status'),
      control: filterBody(quotedCmp('status', false)),
      variant: filterBody('status'),
    })
    assert.equal(res.ok, true)
    if (!res.ok || res.kind !== 'host_pair') return
    assert.equal(res.baseValue, 'status')
    assert.equal(res.preferredStyle, 'single_quote')
    assert.equal(attrOf(res.args.baseline), '{{boolBase}}')
    assert.equal(attrOf(res.args.control), '{{boolFalse}}')
    assert.equal(attrOf(res.args.variant), '{{boolTrue}}')
  })
})

describe('loopback nested-JSON filter vulnerable vs clean twins (0 FP)', () => {
  const ERGONOMIC_FORMS: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    [
      '{{true}}/{{false}} aliases',
      {
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody('{{base}}'),
        control: filterBody('{{true}}'),
        variant: filterBody('{{false}}'),
      },
    ],
    [
      'status{{boolTrueSuffix}} + baseline {{boolBase}}',
      {
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody('{{boolBase}}'),
        control: filterBody('status{{boolTrueSuffix}}'),
        variant: filterBody('status{{boolFalseSuffix}}'),
      },
    ],
    [
      'status {{boolTrue}} redundant base echo',
      {
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody('status'),
        control: filterBody('status {{boolTrue}}'),
        variant: filterBody('status {{boolFalse}}'),
      },
    ],
    [
      'single-template {{bool}} form',
      { ...BASE_POST, booleanBase: 'status', json: filterBody('{{bool}}') },
    ],
    [
      'concrete template + param payload[0].attribute_key',
      { ...BASE_POST, json: filterBody('status'), param: SHORT_PATH },
    ],
  ]

  test('every ergonomic form confirms on vulnerable twin and rejects on all 3 clean twins (0 FP)', async () => {
    for (const [label, args] of ERGONOMIC_FORMS) {
      const vuln = await runFilterLoopback('vulnerable', args)
      assert.equal(vuln.resp.ok, true, `${label} vulnerable rpc: ${vuln.resp.error ?? ''}`)
      assert.equal(
        (vuln.out.hostBooleanPair as { baseValue?: string } | undefined)?.baseValue,
        'status',
        `${label}: baseValue`,
      )
      assert.equal(
        (vuln.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
        true,
        `${label}: kernelCustody must confirm`,
      )
      assert.equal(vuln.custody.confirmed, true, `${label} custody: ${vuln.custody.reason}`)
      assert.equal(
        vuln.adjudication.confirmed,
        true,
        `${label} adjudication: ${vuln.adjudication.reason ?? ''}`,
      )

      for (const [twinLabel, mode] of [
        ['clean twin A (allowlist)', 'clean_allowlist'],
        ['clean twin B (echo/noise)', 'clean_echo'],
        ['clean twin C (500 error)', 'clean_error'],
      ] as const) {
        const clean = await runFilterLoopback(mode, args)
        assert.equal(clean.out.confirmed, false, `${label}: ${twinLabel} must reject (0 FP)`)
        assert.notEqual(
          (clean.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed,
          true,
          `${label}: ${twinLabel} kernelCustody (0 FP)`,
        )
        assert.equal(clean.custody.confirmed, false, `${label}: ${twinLabel} custody (0 FP)`)
        assert.equal(
          clean.adjudication.confirmed,
          false,
          `${label}: ${twinLabel} adjudication (0 FP)`,
        )
      }
    }
  })
})
