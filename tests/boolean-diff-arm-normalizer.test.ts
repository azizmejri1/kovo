/**
 * Unit & loopback vulnerable-vs-clean-twin (0 FP) suite for `boolean-diff-arm-normalizer.ts`,
 * fail-closed unstamped boolean confirmation guard, Mode D preflight preservation in
 * `script-nonauthz-custody.ts`, and Mode A `sqli_boolean` / `sqli_error` recovery hints.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { handleProveDifferential } from '../src/server/verify-prove-handlers.ts'
import { adjudicateScriptNonAuthzCustody } from '../src/server/verify/adjudicator/script-nonauthz-custody.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  queryDifferentialCustodyFromFacts,
  queryDifferentialCustodyHint,
} from '../src/server/verify/compiler/query-differential-host-custody.ts'
import {
  booleanParityDefectHint,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import { checkDifferentialArmParity } from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { finishBooleanDifferential } from '../src/server/verify/inline/verify-prove-handlers-differential.ts'
import type {
  ProveHandlerHost,
  ProveHttpExchangeResult,
} from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4299'
const QUERY_ROUTE = '/api/records'
const POST_ROUTE = '/api/records/filter'
const PERSONAS = {
  peer_member: { secret: 'tok-norm-peer-member', role: 'member (org-a)', privilege: 'member' },
  org_a_owner: { secret: 'tok-norm-org-owner', role: 'owner (org-a)', privilege: 'owner' },
} as const
type PersonaHandle = keyof typeof PERSONAS
type Twin = 'vulnerable' | 'clean'

const qRef = (ref: string) => `${QUERY_ROUTE}?ref=${ref}`
const jPost = (ref: string) => ({ method: 'POST', path: POST_ROUTE, json: { filter: { ref } } })
const normOf = (args: Record<string, unknown>) => normalizeBooleanDiffArgs(ORIGIN, args, 's1')
/** Whole-leaf placeholder (an entire JSON string value) on baseline / control / variant after normalization. */
const leafOf = (arm: unknown) => /"(\{\{bool\w+\}\})"/.exec(JSON.stringify(arm))?.[1]
const armRefs = (a: Record<string, unknown>) => [a.baseline, a.control, a.variant].map(leafOf)
const WHOLE_LEAF = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}']
const ROWS = {
  count: 2,
  records: [
    { id: 'item_77', label: 'alpha' },
    { id: 'item_78', label: 'beta' },
  ],
}
const EMPTY = { count: 0, records: [] }

/** Parse a host-minted comparison suffix structurally for the generic loopback twin. */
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

async function startGenericTwin(twin: Twin, expectedBase: string, requireSingleQuote = false) {
  const srv = createServer((req, res) => {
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
      if (url.pathname === QUERY_ROUTE && req.method === 'GET') {
        value = url.searchParams.get('ref') ?? ''
      } else if (url.pathname === POST_ROUTE && req.method === 'POST') {
        try {
          const parsed = JSON.parse(raw) as { filter?: { ref?: unknown } }
          value = String(parsed.filter?.ref ?? '')
        } catch {
          return send(400, { error: 'invalid_json' })
        }
      } else {
        return send(404, { error: 'not_found' })
      }
      if (twin === 'clean') {
        return send(200, value === expectedBase ? ROWS : EMPTY)
      }
      const parsed = parseComparison(value)
      if (parsed.base !== expectedBase) return send(200, EMPTY)
      if (requireSingleQuote && value !== expectedBase && !parsed.quoted) {
        return send(500, { error: 'type_error' })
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

function makeRpc(origin: string, runId: string) {
  return new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [origin],
  })
}

async function runLoopbackBooleanDiff(
  twin: Twin,
  expectedBase: string,
  args: Record<string, unknown>,
  requireSingleQuote = false,
) {
  const app = await startGenericTwin(twin, expectedBase, requireSingleQuote)
  const runId = `run-norm-${twin}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = makeRpc(app.origin, runId)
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
    return { resp, out: resp.result ?? {}, stamped, custody, rpc, runId, origin: app.origin }
  } finally {
    await rpc.close()
    await app.close()
    await disposeRunScope(runId)
  }
}

function makeStubHost(runId: string): { host: ProveHandlerHost; sent: number } {
  const transcript = new TranscriptStore(undefined, { runId })
  const state = { sent: 0 }
  const host: ProveHandlerHost = {
    runId,
    transcript,
    defaultOrigin: ORIGIN,
    canaryBroker: undefined,
    async runHttpExchange(args, _nonce, stamps): Promise<ProveHttpExchangeResult> {
      state.sent += 1
      const pathAndQuery = String(args.path ?? '/')
      const body = pathAndQuery.includes('alt') ? JSON.stringify(EMPTY) : JSON.stringify(ROWS)
      const rec = transcript.record({
        op: 'http',
        startedAt: Date.now(),
        durationMs: 5,
        request: {
          origin: ORIGIN,
          method: String(args.method ?? 'GET'),
          pathAndQuery,
          headers: {},
          bodyBytes: 0,
          bodySha256: '0',
          personaHandle: typeof args.persona === 'string' ? args.persona : null,
          sessionRole: typeof args.sessionGroupRole === 'string' ? args.sessionGroupRole : null,
          nonce: 'n',
        },
        response: {
          status: 200,
          headers: { 'content-type': 'application/json' },
          bodyBytes: body.length,
          bodySha256: `sha-${state.sent}`,
          mediaType: 'application/json',
          redirectOrigins: [],
        },
        body,
        ...(stamps?.hostBooleanPair ? { hostBooleanPair: stamps.hostBooleanPair } : {}),
      })
      return {
        exchangeId: rec.exchangeId,
        status: 200,
        method: String(args.method ?? 'GET'),
        pathAndQuery,
        headers: { 'content-type': 'application/json' },
        body,
        bodyPreview: body,
        bodyBytes: body.length,
        bodySha256: `sha-${state.sent}`,
        durationMs: 5,
        personaHandle: typeof args.persona === 'string' ? args.persona : null,
      }
    },
    runOob: async () => ({}),
    runRace: async () => ({}),
    scrubRecord: v => v,
  }
  return {
    host,
    get sent() {
      return state.sent
    },
  }
}

describe('boolean-diff-arm-normalizer unit behavior', () => {
  test('derives omitted booleanBase structurally from concrete baseline arm (never silent "1")', () => {
    const queryNorm = normOf({
      baseline: qRef('item_77'),
      control: qRef('{{boolTrue}}'),
      variant: qRef('{{boolFalse}}'),
    })
    assert.equal(queryNorm.ok, true)
    assert.equal(queryNorm.ok && queryNorm.kind, 'host_pair')
    if (!queryNorm.ok || queryNorm.kind !== 'host_pair') return
    assert.equal(queryNorm.baseValue, 'item_77')
    assert.deepEqual(armRefs(queryNorm.args), WHOLE_LEAF)

    const jsonNorm = normOf({
      baseline: jPost('slug-42'),
      control: jPost('{{boolTrue}}'),
      variant: jPost('{{boolFalse}}'),
    })
    assert.equal(jsonNorm.ok && jsonNorm.kind === 'host_pair' && jsonNorm.baseValue, 'slug-42')
  })

  test('derives booleanBase from request-shaped booleanBase object', () => {
    const norm = normOf({
      booleanBase: jPost('real-99'),
      baseline: jPost('{{boolBase}}'),
      control: jPost('{{boolTrue}}'),
      variant: jPost('{{boolFalse}}'),
    })
    assert.equal(norm.ok, true)
    if (!norm.ok || norm.kind !== 'host_pair') return
    assert.equal(norm.baseValue, 'real-99')
    assert.deepEqual(armRefs(norm.args), WHOLE_LEAF)
  })

  test('synthesizes missing baseline arm when booleanBase and true/false arms are present', () => {
    const norm = normOf({
      booleanBase: 'item_77',
      control: jPost('{{boolTrue}}'),
      variant: jPost('{{boolFalse}}'),
    })
    assert.equal(norm.ok, true)
    if (!norm.ok || norm.kind !== 'host_pair') return
    assert.equal(norm.baseValue, 'item_77')
    assert.deepEqual(armRefs(norm.args), WHOLE_LEAF)
    const baseArm = norm.args.baseline as { json?: { filter?: { ref?: string } } }
    assert.equal(baseArm.json?.filter?.ref, '{{boolBase}}')
  })

  test('normalizes embedded prefix, prefix+suffix, and suffix placeholders into whole-leaf host pairs', () => {
    const prefNorm = normOf({
      booleanBase: 'item_77',
      baseline: qRef('ns:{{boolBase}}'),
      control: qRef('ns:{{boolTrue}}'),
      variant: qRef('ns:{{boolFalse}}'),
    })
    assert.equal(prefNorm.ok, true)
    if (prefNorm.ok && prefNorm.kind === 'host_pair') {
      assert.equal(prefNorm.baseValue, 'ns:item_77')
      assert.deepEqual(armRefs(prefNorm.args), WHOLE_LEAF)
      assert.equal(
        (prefNorm.args.control as { query?: Record<string, string> }).query?.ref,
        '{{boolTrue}}',
      )
    }

    const wrapNorm = normOf({
      baseline: qRef('pre_item_77_post'),
      control: qRef('pre_{{boolTrue}}_post'),
      variant: qRef('pre_{{boolFalse}}_post'),
    })
    assert.equal(wrapNorm.ok, true)
    if (wrapNorm.ok && wrapNorm.kind === 'host_pair') {
      assert.equal(wrapNorm.baseValue, 'pre_item_77_post')
      assert.deepEqual(armRefs(wrapNorm.args), WHOLE_LEAF)
    }

    const sufNorm = normOf({
      baseline: qRef('item_77'),
      control: qRef('item_77{{boolTrueSuffix}}'),
      variant: qRef('item_77{{boolFalseSuffix}}'),
    })
    assert.equal(sufNorm.ok, true)
    if (sufNorm.ok && sufNorm.kind === 'host_pair') {
      assert.equal(sufNorm.baseValue, 'item_77')
      assert.deepEqual(armRefs(sufNorm.args), WHOLE_LEAF)
    }

    const mismatch = normOf({
      booleanBase: 'item_77',
      control: qRef('a:{{boolTrue}}'),
      variant: qRef('b:{{boolFalse}}'),
    })
    assert.equal(mismatch.ok, false)
    if (!mismatch.ok) {
      assert.equal(mismatch.rejectedBy, 'boolean_base_mismatch')
      assert.equal(mismatch.parityDefect, 'placeholder_affix_mismatch')
      assert.ok(mismatch.hint.length > 0)
    }
  })

  test('converts unambiguous opposite literal predicates and fails closed with parityDefect + hint on defects', () => {
    const lit = normOf({
      control: qRef('item_77%27%20AND%20%271%27%3D%271%27--'),
      variant: qRef('item_77%27%20AND%20%271%27%3D%272%27--'),
    })
    assert.equal(lit.ok, true)
    if (lit.ok && lit.kind === 'host_pair') {
      assert.equal(lit.baseValue, 'item_77')
      assert.deepEqual(armRefs(lit.args), WHOLE_LEAF)
      assert.equal(lit.preferredStyle, 'single_quote')
    }

    const q = qRef
    const cases: Array<[string, Record<string, unknown>, string]> = [
      [
        'missing booleanBase with {{boolBase}}',
        { baseline: q('{{boolBase}}'), control: q('{{boolTrue}}'), variant: q('{{boolFalse}}') },
        'missing_boolean_base',
      ],
      [
        'empty booleanBase',
        { booleanBase: '   ', control: q('{{boolTrue}}'), variant: q('{{boolFalse}}') },
        'empty_boolean_base',
      ],
      [
        'conflicting baseline vs booleanBase',
        {
          booleanBase: 'alpha',
          baseline: q('beta'),
          control: q('{{boolTrue}}'),
          variant: q('{{boolFalse}}'),
        },
        'baseline_base_value_mismatch',
      ],
      [
        'mismatched literal arm bases',
        { control: q('10%20AND%201%3D1'), variant: q('99%20AND%201%3D2') },
        'arm_base_value_mismatch',
      ],
      [
        'same-truth literal predicates',
        { control: q('10%20AND%201%3D1'), variant: q('10%20AND%202%3D2') },
        'same_truth_predicates',
      ],
      [
        'standalone empty-base predicate',
        { control: q('1%3D1'), variant: q('1%3D2') },
        'standalone_predicate_forbidden',
      ],
      [
        'baseline identity mismatch on extra param',
        {
          booleanBase: '10',
          baseline: `${q('{{boolBase}}')}&extra=1`,
          control: q('{{boolTrue}}'),
          variant: q('{{boolFalse}}'),
        },
        'baseline_arm_identity_mismatch',
      ],
      [
        'sqli_boolean without placeholders or literal predicates',
        { vulnClass: 'sqli_boolean', control: q('alpha'), variant: q('beta') },
        'missing_host_boolean_pair',
      ],
    ]
    for (const [label, input, expectedDefect] of cases) {
      const res = normalizeBooleanDiffArgs(ORIGIN, input, 's1')
      assert.equal(res.ok, false, label)
      if (!res.ok) {
        assert.equal(res.rejectedBy, 'boolean_base_mismatch', label)
        assert.equal(res.parityDefect, expectedDefect, label)
        assert.ok(res.hint.length > 0, `${label}: hint must be populated`)
      }
    }

    // Direct checkDifferentialArmParity baseline identity mismatch also emits typed parityDefect + hint.
    const { host } = makeStubHost('run-parity-direct')
    const par = checkDifferentialArmParity(
      host,
      'boolean',
      { origin: ORIGIN, method: 'GET', path: `${QUERY_ROUTE}?ref=a` },
      { origin: ORIGIN, method: 'GET', path: `${QUERY_ROUTE}?ref=b` },
      { origin: ORIGIN, method: 'GET', path: `${QUERY_ROUTE}?ref=a&extra=1` },
    )
    assert.equal(par.ok, false)
    if (!par.ok) {
      assert.equal(par.response.rejectedBy, 'boolean_base_mismatch')
      assert.equal(par.response.parityDefect, 'baseline_arm_identity_mismatch')
      assert.equal(
        par.response.hint,
        booleanParityDefectHint('baseline_arm_identity_mismatch', 'ref'),
      )
    }
    void disposeRunScope('run-parity-direct')
  })
})

describe('fail-closed unstamped boolean confirmation guard', () => {
  test('finishBooleanDifferential NEVER returns confirmed: true without a host-minted pair and baseline', async () => {
    const { host } = makeStubHost('run-unstamped-guard')
    const exA = await host.runHttpExchange({ path: `${QUERY_ROUTE}?ref=plain`, method: 'GET' }, 'n')
    const exB = await host.runHttpExchange({ path: `${QUERY_ROUTE}?ref=alt`, method: 'GET' }, 'n')
    const exA2 = await host.runHttpExchange(
      { path: `${QUERY_ROUTE}?ref=plain`, method: 'GET' },
      'n',
    )
    const exB2 = await host.runHttpExchange({ path: `${QUERY_ROUTE}?ref=alt`, method: 'GET' }, 'n')

    const baseInput = {
      host,
      args: { vulnClass: 'sqli_boolean' },
      rounds: 2,
      message: undefined,
      differingParam: 'ref',
      controlExchanges: [exA, exA2],
      variantExchanges: [exB, exB2],
      baselineExchanges: [],
      controlIds: [exA.exchangeId, exA2.exchangeId],
      variantIds: [exB.exchangeId, exB2.exchangeId],
    }
    const unstamped = finishBooleanDifferential(baseInput, null, null) as Record<string, unknown>
    assert.equal(unstamped.confirmed, false)
    assert.equal(unstamped.ok, false)
    assert.ok((unstamped.missingEvidence as string[]).includes('host_boolean_pair_custody_missing'))
    assert.ok(typeof unstamped.hint === 'string' && unstamped.hint.length > 0)

    const pair = defaultHostMintedOracle.mintBooleanPair('item_77', {
      style: 'numeric',
      binding: {
        runId: host.runId,
        origin: ORIGIN,
        method: 'GET',
        route: QUERY_ROUTE,
        param: 'ref',
      },
    })
    const noBaseline = finishBooleanDifferential(
      baseInput,
      { ok: true, sharedBase: 'item_77', controlTruth: true, variantTruth: false },
      pair,
    ) as Record<string, unknown>
    assert.equal(noBaseline.confirmed, false)
    assert.equal(noBaseline.ok, false)
    assert.ok(
      (noBaseline.missingEvidence as string[]).includes('host_boolean_pair_custody_missing'),
    )
  })

  test('handleProveDifferential fails closed before sending traffic when sqli_boolean arms lack placeholders', async () => {
    const stub = makeStubHost('run-no-traffic-sqli')
    const res = (await handleProveDifferential(
      stub.host,
      {
        mode: 'boolean',
        vulnClass: 'sqli_boolean',
        control: `${QUERY_ROUTE}?ref=plain`,
        variant: `${QUERY_ROUTE}?ref=alt`,
      },
      'n',
    )) as Record<string, unknown>
    assert.equal(res.ok, false)
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'boolean_base_mismatch')
    assert.equal(res.parityDefect, 'missing_host_boolean_pair')
    assert.equal(stub.sent, 0)
    await disposeRunScope('run-no-traffic-sqli')
  })
})

describe('Mode D preflight preservation in script-nonauthz-custody.ts', () => {
  test('preserves boolean_base_mismatch and privileged-persona preflight errors', async () => {
    const app = await startGenericTwin('vulnerable', 'item_77')
    const runIds: string[] = []
    const runCase = async (tag: string, diffArgs?: Record<string, unknown>) => {
      const runId = `run-preflight-${tag}-${Math.random().toString(16).slice(2, 8)}`
      runIds.push(runId)
      const rpc = makeRpc(app.origin, runId)
      await rpc.start()
      try {
        await rpcCall(rpc, 'http', {
          method: 'GET',
          path: `${QUERY_ROUTE}?ref=item_77`,
          persona: 'peer_member',
        })
        const diff = diffArgs
          ? await rpcCall(rpc, 'prove.differential', { mode: 'boolean', ...diffArgs })
          : null
        const hostTx = rpc.buildHostSignedTranscript()
        const origins = new Map((hostTx.entries ?? []).map(e => [e.exchangeId, app.origin]))
        return {
          diff,
          adj: adjudicateScriptNonAuthzCustody('sqli_boolean', hostTx, runId, origins),
        }
      } finally {
        await rpc.close()
      }
    }
    try {
      // (1) Exploratory ctx.http + boolean_base_mismatch preserves parityDefect + hint.
      const c1 = await runCase('mismatch', {
        persona: 'peer_member',
        booleanBase: 'item_77',
        baseline: `${QUERY_ROUTE}?ref=other_99`,
        control: `${QUERY_ROUTE}?ref={{boolTrue}}`,
        variant: `${QUERY_ROUTE}?ref={{boolFalse}}`,
      })
      assert.equal(c1.diff?.result?.rejectedBy, 'boolean_base_mismatch')
      assert.equal(c1.diff?.result?.parityDefect, 'baseline_base_value_mismatch')
      assert.equal(c1.adj.confirmed, false)
      assert.equal(c1.adj.rejectedBy, 'boolean_base_mismatch')
      assert.equal(c1.adj.evidence.booleanPairPreflightRejected, true)
      assert.equal(c1.adj.evidence.parityDefect, 'baseline_base_value_mismatch')
      assert.equal(c1.adj.evidence.missingEvidence, 'boolean_base_value_parity')
      assert.ok((c1.adj.recoveryHint ?? '').includes('booleanBase'), c1.adj.recoveryHint ?? '')

      // (2) Exploratory ctx.http + boolean_privileged_persona_forbidden preserves persona error.
      const c2 = await runCase('priv', {
        persona: 'org_a_owner',
        booleanBase: 'item_77',
        baseline: `${QUERY_ROUTE}?ref={{boolBase}}`,
        control: `${QUERY_ROUTE}?ref={{boolTrue}}`,
        variant: `${QUERY_ROUTE}?ref={{boolFalse}}`,
      })
      assert.equal(c2.diff?.result?.rejectedBy, 'boolean_privileged_persona_forbidden')
      assert.equal(c2.adj.confirmed, false)
      assert.equal(c2.adj.rejectedBy, 'boolean_privileged_persona_forbidden')
      assert.equal(c2.adj.evidence.booleanPairPreflightRejected, true)
      assert.ok((c2.adj.recoveryHint ?? '').includes('org_a_owner'), c2.adj.recoveryHint ?? '')

      // (3) Raw ctx.http-only script (no booleanDiff call) still gets host_boolean_pair_custody_missing.
      const c3 = await runCase('raw')
      assert.equal(c3.adj.confirmed, false)
      assert.equal(c3.adj.rejectedBy, 'host_boolean_pair_custody_missing')
    } finally {
      await app.close()
      await Promise.all(runIds.map(id => disposeRunScope(id)))
    }
  })
})

describe('Mode A sqli_boolean vs sqli_error oracle-specific hints', () => {
  function rawHttpLog(runId: string): HostFactLog {
    const log = new HostFactLog({ runId })
    for (const [exchangeId, ref, status, rawResponseBody] of [
      ['ex-1', 'item_77', 200, JSON.stringify(ROWS)],
      ['ex-2', 'item_77_err', 500, '{"error":"syntax"}'],
    ] as const) {
      log.recordExchange({
        exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: qRef(ref),
        status,
        requestHeaders: {},
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody,
        actor: 'peer_member',
      })
    }
    return log
  }

  test('Mode A sqli_boolean never tells the model to cite more raw http_send rounds', async () => {
    const out = await verifyNonAuthzFinding({
      oracle: 'sqli_boolean',
      factLog: rawHttpLog('run-modea-bool'),
      exchangeIds: ['ex-1', 'ex-2'],
    })
    assert.equal(out.verified, false)
    if (out.verified) return
    assert.equal(out.failureCode, 'host_boolean_pair_custody_missing')
    assert.equal(out.nextHint.includes('cite EVERY host round'), false, out.nextHint)
    assert.ok(
      out.nextHint.includes('verify_finding({ oracle: "sqli_boolean", script })'),
      out.nextHint,
    )
    assert.ok(out.nextHint.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE), out.nextHint)
  })

  test('Mode A sqli_error does not auto-relabel and teaches booleanDiff, timingDiff, and injection', async () => {
    const out = await verifyNonAuthzFinding({
      oracle: 'sqli_error',
      factLog: rawHttpLog('run-modea-err'),
      exchangeIds: ['ex-1', 'ex-2'],
    })
    assert.equal(out.verified, false)
    if (out.verified) return
    assert.equal(out.failureCode, 'host_boolean_pair_custody_missing')
    assert.ok((out.reason ?? '').startsWith('sqli_error:'), out.reason ?? '')
    for (const token of [
      'error-only',
      '"sqli_boolean"',
      BOOLEAN_DIFF_SCRIPT_EXAMPLE,
      'blind_time_sqli',
      'ctx.prove.timingDiff',
      'ctx.prove.injection',
    ]) {
      assert.ok(out.nextHint.includes(token), `expected "${token}" in ${out.nextHint}`)
    }
    assert.equal(out.nextHint.includes('cite EVERY host round'), false, out.nextHint)
  })

  test('uncited_boolean_pair_round still explicitly asks for all rounds of the stamped booleanDiff call', () => {
    const hint = queryDifferentialCustodyHint('sqli_boolean', 'uncited_boolean_pair_round')
    assert.ok(hint.includes('every stamped baseline/true/false exchangeId'), hint)
  })
})

describe('generic loopback vulnerable vs clean twin (0 FP)', () => {
  async function assertTwinPair(
    expectedBase: string,
    args: Record<string, unknown>,
    opts?: { requireSingleQuote?: boolean; checkCustody?: boolean; checkBaselineIds?: boolean },
  ) {
    const vuln = await runLoopbackBooleanDiff(
      'vulnerable',
      expectedBase,
      args,
      opts?.requireSingleQuote ?? false,
    )
    assert.equal(vuln.resp.ok, true, vuln.resp.error ?? '')
    assert.equal(
      (vuln.out.hostBooleanPair as { baseValue?: string } | undefined)?.baseValue,
      expectedBase,
    )
    assert.equal((vuln.out.kernelCustody as { confirmed?: boolean } | undefined)?.confirmed, true)
    if (opts?.checkCustody !== false)
      assert.equal(vuln.custody.confirmed, true, vuln.custody.reason)
    if (opts?.checkBaselineIds) {
      assert.ok(Array.isArray(vuln.out.baselineIds) && vuln.out.baselineIds.length >= 2)
    }
    const clean = await runLoopbackBooleanDiff(
      'clean',
      expectedBase,
      args,
      opts?.requireSingleQuote ?? false,
    )
    assert.equal(clean.out.confirmed, false)
    assert.equal(clean.custody.confirmed, false, 'clean twin must reject (0 FP)')
  }

  test('real base derived from baseline arm (no booleanBase arg): confirms vulnerable twin, rejects clean twin', async () => {
    await assertTwinPair('item_77', {
      persona: 'peer_member',
      baseline: `${QUERY_ROUTE}?ref=item_77`,
      control: `${QUERY_ROUTE}?ref={{boolTrue}}`,
      variant: `${QUERY_ROUTE}?ref={{boolFalse}}`,
    })
  })

  test('embedded prefix around placeholders (ns:{{boolTrue}}/ns:{{boolFalse}}): confirms vulnerable twin, rejects clean twin', async () => {
    await assertTwinPair('ns:item_77', {
      persona: 'peer_member',
      baseline: `${QUERY_ROUTE}?ref=ns:item_77`,
      control: `${QUERY_ROUTE}?ref=ns:{{boolTrue}}`,
      variant: `${QUERY_ROUTE}?ref=ns:{{boolFalse}}`,
    })
  })

  test('synthesized baseline arm + POST JSON single-quoted sink: confirms vulnerable twin, rejects clean twin', async () => {
    await assertTwinPair(
      'item_77',
      {
        method: 'POST',
        path: POST_ROUTE,
        persona: 'peer_member',
        booleanBase: 'item_77',
        control: { json: { filter: { ref: '{{boolTrue}}' } } },
        variant: { json: { filter: { ref: '{{boolFalse}}' } } },
      },
      { requireSingleQuote: true, checkCustody: false, checkBaselineIds: true },
    )
  })

  test('literal opposite predicates converted to host pair: confirms vulnerable twin, rejects clean twin', async () => {
    await assertTwinPair(
      'item_77',
      {
        persona: 'peer_member',
        control: `${QUERY_ROUTE}?ref=item_77%27%20AND%20%271%27%3D%271%27--`,
        variant: `${QUERY_ROUTE}?ref=item_77%27%20AND%20%271%27%3D%272%27--`,
      },
      { requireSingleQuote: true },
    )
  })
})
