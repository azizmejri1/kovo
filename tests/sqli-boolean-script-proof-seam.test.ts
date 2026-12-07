/**
 * `sqli_boolean` script-proof seam: class-aware hints, host differential arm shaping, and transcript adjudication.
 *
 * Live failure class (Chatwoot v3.15.0 JSON-body POST filter endpoint, DeepSeek V4.1 Flash, 46 `verify_finding`
 * calls with `oracle: "sqli_boolean"`):
 *   1. Every `claims_missing` / receipt rejection returned the AuthZ hint (`prove_access_boundary`, `ctx.prove.isolation`)
 *      instead of `ctx.prove.booleanDiff`.
 *   2. A claim-less `ctx.http` transcript was adjudicated as a single-hop receipt labelled `sqli_boolean`, which has
 *      no receipt rule ("No confirmation rule ...").
 *   3. The host arm normalizer dropped `json` arm bodies, so arms went out body-less and identical. It also rejected
 *      request-shaped `booleanBase` objects, path-less `{ json }` arms, and `controlArm` / `probeArm` aliases.
 * The vulnerable twin must confirm, and the clean twin and unstamped transcripts must reject (0 FP). Probe values
 * are the host-minted boolean pair placeholders (`{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}`).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  adjudicateScriptProofTranscript,
  scriptProofAdjudicationTrigger,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { nonAuthzScriptUsageHint } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import {
  BOOLEAN_DIFF_SCRIPT_EXAMPLE,
  shapeDifferentialArgs,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import { KOVO_VERIFY_USAGE_HINT, verifyScript } from '../src/server/verify/script/verify-runner.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'org_a_member'
const SECRET = 'tok-qd-seam-org-a-member'
const FILTER = '/api/v1/accounts/1/contacts/filter'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']

type Twin = 'vulnerable' | 'clean'

/**
 * Filter endpoint twin. The vulnerable twin evaluates a trailing `a=b` comparison token appended to the numeric
 * filter value (the host-minted numeric pair). The clean twin binds the value as data, so only an exact numeric
 * value matches.
 */
async function startFilterApp(twin: Twin): Promise<{ origin: string; close: () => Promise<void> }> {
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`)
        return send(401, { error: 'unauthenticated' })
      if (new URL(req.url ?? '/', 'http://x').pathname !== FILTER || req.method !== 'POST')
        return send(404, {})
      let value = ''
      try {
        const body = JSON.parse(raw) as { payload?: Array<{ values?: unknown[] }> }
        value = String(body.payload?.[0]?.values?.[0] ?? '')
      } catch {
        return send(400, { error: 'bad_json' })
      }
      const tokens = value.split(' ')
      const cmp = tokens.at(-1)?.split('=') ?? []
      const holds = tokens.length === 1 || (cmp.length === 2 && cmp[0] === cmp[1])
      const matches =
        twin === 'vulnerable' ? /^\d+$/.test(tokens[0] ?? '') && holds : /^\d+$/.test(value)
      return send(
        200,
        matches
          ? {
              meta: { count: 2 },
              payload: [
                { id: 1, name: 'alpha' },
                { id: 2, name: 'beta' },
              ],
            }
          : { meta: { count: 0 }, payload: [] },
      )
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const persona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member (org-a)',
    privilege: 'member',
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: SECRET,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return new Map([[PERSONA, persona]])
}

function grantFor(origin: string, personas: Map<string, ResolvedPersona>): Grant {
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

type RpcResult = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcOnSocket(
  socketPath: string,
  token: string,
  nonce: string,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResult> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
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
            resolve(JSON.parse(data) as RpcResult)
          } catch (e) {
            reject(e)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(payload)
  })
}

/** The filter body with `value` as the single filter value (the one parameter the arms differ on). */
const filterBody = (value: string) => ({
  payload: [
    { attribute_key: 'name', filter_operator: 'equal_to', values: [value], query_operator: null },
  ],
})

type ScriptStep = (
  rpc: (op: string, args: Record<string, unknown>) => Promise<RpcResult>,
  origin: string,
) => Promise<void>

/** Fake worker backend: runs `steps` over the real verify RPC socket, then returns zero claims (=> `claims_missing`). */
function scriptBackend(origin: string, steps: ScriptStep, results: RpcResult[]): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(
      _id: string,
      _signal: AbortSignal,
      opts?: WorkerSessionOptions,
    ): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused,
        exec: unused,
        analyze: unused,
        sast: unused,
        runScript: unused,
        verifyStaticAst: unused,
        async verifyScript(): Promise<VerifyScriptResult> {
          const token = readFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
          const { nonce } = JSON.parse(
            readFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), 'utf8'),
          ) as { nonce: string }
          const rpc = async (op: string, args: Record<string, unknown>) => {
            const r = await rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, op, args)
            results.push(r)
            return r
          }
          await steps(rpc, origin)
          return {
            runtime: 'ts',
            result: { title: 'contacts filter boolean differential', nonce, claims: [] },
            stdout: '',
            stderr: '',
            exitCode: 0,
            durationMs: 5,
            timedOut: false,
          }
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

async function runScript(twin: Twin, steps: ScriptStep, vulnClass = 'sqli_boolean') {
  const app = await startFilterApp(twin)
  try {
    const personas = personasFor(app.origin)
    const runId = `run-qd-seam-${twin}-${Math.random().toString(16).slice(2, 10)}`
    const results: RpcResult[] = []
    const classHint = nonAuthzScriptUsageHint(vulnClass)
    const proof = await runAgentScriptProof({
      script: '// reproducer executed by the fake backend',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: scriptBackend(app.origin, steps, results),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(20_000),
      ...(classHint ? { usageHint: classHint } : {}),
    })
    const adj = adjudicateScriptProofTranscript({
      proof,
      runId,
      personas,
      vulnClassHint: vulnClass,
      credentialProvenance: null,
    })
    return { proof, adj, results }
  } finally {
    await app.close()
  }
}

/** Flash attempt #8/#28 shape: a request-shaped `booleanBase` plus path-less `{ json }` arms. */
const requestShapedBase: ScriptStep = async rpc => {
  await rpc('prove.differential', {
    mode: 'boolean',
    booleanBase: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('10') },
    baseline: { json: filterBody('{{boolBase}}') },
    control: { json: filterBody('{{boolTrue}}') },
    variant: { json: filterBody('{{boolFalse}}') },
  })
}

describe('sqli_boolean hints never teach an AuthZ helper', () => {
  test('nonAuthzScriptUsageHint routes query_differential classes to the exact booleanDiff example (<= 320 chars)', () => {
    for (const cls of ['sqli_boolean', 'nosqli', 'sqli_error', 'sqli', 'SQLi-Boolean']) {
      const hint = nonAuthzScriptUsageHint(cls)
      assert.ok(hint, cls)
      assert.ok(
        hint.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE),
        `${cls}: renders the exact booleanDiff example`,
      )
      for (const h of [
        '{{boolBase}}',
        '{{boolTrue}}',
        '{{boolFalse}}',
        'booleanBase',
        "method: 'POST'",
        'json:',
        // sqli_error spends its budget relabelling to sqli_boolean / blind_time_sqli instead.
        ...(cls === 'sqli_error' ? ['"sqli_boolean"', 'ctx.prove.timingDiff'] : ['title']),
      ])
        assert.ok(hint.includes(h), `${cls}: hint names ${h}`)
      for (const authz of AUTHZ_HELPERS)
        assert.equal(hint.includes(authz), false, `${cls}: never ${authz}`)
      assert.ok(hint.length <= 320, `${cls}: ${hint.length} chars`)
    }
    assert.match(nonAuthzScriptUsageHint('blind_time_sqli') ?? '', /ctx\.prove\.timingDiff/)
    assert.match(nonAuthzScriptUsageHint('sqli_time') ?? '', /ctx\.prove\.timingDiff/)
    for (const authz of ['tenancy_canary', 'bfla', 'intra_tenant_rbac_bfla', '', undefined])
      assert.equal(
        nonAuthzScriptUsageHint(authz),
        null,
        `${String(authz)} keeps the caller's AuthZ hint`,
      )
  })

  test('verifyScript claims_missing carries the class hint when given, the AuthZ default otherwise', async () => {
    const openAttempt = async (): Promise<never> => {
      throw new Error('attempt backend unavailable')
    }
    const candidate = {
      name: 'qd.ts',
      runtime: 'ts' as const,
      code: 'export default async function (ctx) {}',
    }
    const hint = nonAuthzScriptUsageHint('sqli_boolean')!
    const classed = await verifyScript({ candidate, openAttempt, usageHint: hint })
    assert.equal(classed.reason, 'claims_missing')
    assert.equal(classed.usageHint, hint)
    const authz = await verifyScript({ candidate, openAttempt })
    assert.equal(authz.usageHint, KOVO_VERIFY_USAGE_HINT)
  })
})

describe('prove.boolean_or_timing_diff arm shaping and diagnostics', () => {
  test('missing arms name the received keys, the aliases and the exact example', () => {
    const out = shapeDifferentialArgs({
      persona: PERSONA,
      leafPath: 'payload.0.values.0',
      controlArm: 'arm-handle',
    })
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.ok(
      out.error.startsWith(
        'prove_boolean_or_timing_diff (ctx.prove.booleanDiff / timingDiff) requires `control` and `variant`',
      ),
    )
    assert.ok(
      out.error.slice(0, 200).includes('got keys [persona, leafPath, controlArm]'),
      out.error.slice(0, 200),
    )
    assert.ok(out.error.includes('trueArm') && out.error.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE))
  })

  test('aliases, shared top-level request fields, request wrappers and bare JSON-body arms shape into full POST arms', () => {
    const shapes: Record<string, unknown>[] = [
      {
        method: 'POST',
        path: FILTER,
        persona: PERSONA,
        control: filterBody('a'),
        variant: filterBody('b'),
      },
      {
        booleanBase: { persona: PERSONA, method: 'POST', path: FILTER },
        trueArm: { json: filterBody('a') },
        falseArm: { json: filterBody('b') },
      },
      {
        request: { persona: PERSONA, method: 'POST', url: FILTER },
        controlArm: { json: filterBody('a') },
        probeArm: { json: filterBody('b') },
      },
      {
        control: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
          valuePath: 'x',
        },
        variant: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('b') },
        },
      },
      {
        control: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
        variant: { persona: PERSONA, method: 'POST', path: FILTER, jsonBody: filterBody('b') },
      },
    ]
    for (const [i, shape] of shapes.entries()) {
      const out = shapeDifferentialArgs(shape)
      assert.equal(out.ok, true, `shape ${i}`)
      if (!out.ok) continue
      for (const [arm, value] of [
        ['control', 'a'],
        ['variant', 'b'],
      ] as const) {
        const n = normalizeArmTarget('http://127.0.0.1:1', out.args[arm])
        assert.equal(n.method, 'POST', `shape ${i} ${arm}`)
        assert.equal(n.path, FILTER, `shape ${i} ${arm}`)
        assert.equal(n.persona, PERSONA, `shape ${i} ${arm}`)
        assert.deepEqual(
          JSON.parse(String(n.body)),
          filterBody(value),
          `shape ${i} ${arm}: JSON body is never dropped`,
        )
        assert.equal((n.headers as Record<string, string>)['content-type'], 'application/json')
      }
    }
  })

  test('path-less arms without a shared route fail with the accepted target keys and the received key names', () => {
    assert.throws(
      () => normalizeArmTarget(undefined, { json: filterBody('a') }),
      (e: Error) =>
        e.message.startsWith('HTTP target requires a path/URL string or object') &&
        e.message.includes('url|path') &&
        e.message.includes('got object keys [json]'),
    )
  })
})

describe('sqli_boolean script proofs over the real verify RPC seam', () => {
  test('Flash arm shapes reach the host executor and mint a stamped boolean pair (query_differential kernel custody confirms the vulnerable twin)', async () => {
    const shapes: Array<[string, ScriptStep]> = [
      ['request-shaped booleanBase + { json } arms', requestShapedBase],
      [
        'top-level request + bare JSON-body arms',
        async rpc => {
          await rpc('prove.differential', {
            mode: 'boolean',
            method: 'POST',
            path: FILTER,
            persona: PERSONA,
            booleanBase: '10',
            baseline: filterBody('{{boolBase}}'),
            control: filterBody('{{boolTrue}}'),
            variant: filterBody('{{boolFalse}}'),
          })
        },
      ],
      [
        'full { persona, method, path, json } arms',
        async rpc => {
          const arm = (v: string) => ({
            persona: PERSONA,
            method: 'POST',
            path: FILTER,
            json: filterBody(v),
          })
          await rpc('prove.differential', {
            mode: 'boolean',
            booleanBase: '10',
            baseline: arm('{{boolBase}}'),
            control: arm('{{boolTrue}}'),
            variant: arm('{{boolFalse}}'),
          })
        },
      ],
    ]
    for (const [label, steps] of shapes) {
      const { results } = await runScript('vulnerable', steps)
      const diff = results.at(-1)!
      assert.equal(diff.ok, true, `${label}: ${diff.error ?? ''}`)
      assert.ok(diff.result?.hostBooleanPair, `${label}: host minted the boolean pair`)
      const stats = diff.result?.stats as { differingParam?: string } | undefined
      assert.equal(
        stats?.differingParam,
        'body:payload[0].values[0]',
        `${label}: the JSON body leaf is the single differing param`,
      )
      const custody = diff.result?.kernelCustody as { confirmed?: boolean } | undefined
      assert.equal(
        custody?.confirmed,
        true,
        `${label}: host-stamped arms reach the query_differential kernel`,
      )
    }
  })

  test('claim-less JSON-body POST transcript takes the custody route and fails closed with a typed code (never "No confirmation rule")', async () => {
    const vuln = await runScript('vulnerable', requestShapedBase)
    assert.equal(vuln.proof.verdict.reason, 'claims_missing')
    assert.equal(
      vuln.proof.verdict.usageHint,
      nonAuthzScriptUsageHint('sqli_boolean'),
      'runner relays the class hint',
    )
    assert.ok(vuln.adj, 'claim-less transcript is adjudicated')
    assert.equal(vuln.adj.trigger, 'non_authz_custody_class')
    assert.equal(vuln.adj.reason.includes('No confirmation rule'), false, vuln.adj.reason)
    // R3-05 W10: the receipt `boolean` rule resolves the exact indexed JSON leaf (`body:payload[0].values[0]`) named by
    // the host stamp, so the custody route now re-verifies the body-parameter stamps and confirms the vulnerable twin.
    assert.equal(vuln.adj.confirmed, true, vuln.adj.reason)
    assert.ok(vuln.adj.receiptRow)
    const clean = await runScript('clean', requestShapedBase)
    assert.equal(clean.adj?.confirmed, false, 'clean twin rejects (0 FP)')
    assert.equal(clean.adj?.receiptRow, undefined)
    for (const authz of AUTHZ_HELPERS)
      assert.equal((clean.adj?.recoveryHint ?? '').includes(authz), false)
  })

  test('raw ctx.http transcript (no host pair) fails closed with booleanDiff custody guidance, never "No confirmation rule"', async () => {
    const { adj } = await runScript('vulnerable', async (rpc, origin) => {
      for (const v of ['10', '10 cond_true', '10 cond_false']) {
        await rpc('http', {
          origin,
          method: 'POST',
          path: FILTER,
          persona: PERSONA,
          json: filterBody(v),
        })
      }
    })
    assert.ok(adj)
    assert.equal(adj.trigger, 'non_authz_custody_class')
    assert.equal(adj.confirmed, false)
    assert.equal(adj.rejectedBy, 'host_boolean_pair_custody_missing')
    assert.equal(adj.reason.includes('No confirmation rule'), false, adj.reason)
    assert.ok((adj.recoveryHint ?? '').includes('ctx.prove.booleanDiff'), adj.recoveryHint ?? '')
  })
})

describe('sqli_boolean transcript adjudication rule resolution (pure)', () => {
  const ORIGIN = 'http://127.0.0.1:4100'
  const BINDING = { origin: ORIGIN, method: 'GET', route: '/items', param: 'id' } as const
  function stampedProof(opts: { hardened?: boolean; stripOrigins?: boolean } = {}): {
    proof: ScriptProofTranscriptView
    runId: string
  } {
    const runId = 'run-qd-adj-pure'
    const log = new HostFactLog({ runId })
    const pair = defaultHostMintedOracle.mintBooleanPair('10', {
      style: 'numeric',
      binding: { runId, ...BINDING },
    })
    const rec = (exchangeId: string, arm: 'baseline' | 'true' | 'false', rows: boolean) => {
      const stamp = defaultHostMintedOracle.stampBooleanPairArm(pair, arm, {
        ...BINDING,
        exchangeId,
      })
      log.recordExchange({
        exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: `/items?id=${encodeURIComponent(stamp.mintedValue)}`,
        status: 200,
        requestHeaders: {},
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: rows ? '{"items":[{"name":"alpha"},{"name":"beta"}]}' : '{"items":[]}',
        actor: 'user-a',
        hostBooleanPair: stamp,
      })
    }
    rec('b', 'baseline', true)
    for (const r of [1, 2]) {
      rec(`t${r}`, 'true', true)
      rec(`f${r}`, 'false', Boolean(opts.hardened))
    }
    const signed = log.toHostSignedTranscript()
    const hostTranscript = opts.stripOrigins
      ? { ...signed, entries: (signed.entries ?? []).map(e => ({ ...e, origin: undefined })) }
      : signed
    return {
      runId,
      proof: {
        verdict: { confirmed: false, reason: 'claims_missing', rejectedBy: null },
        receipt: null,
        compositeReceipt: null,
        hostTranscript: hostTranscript as typeof signed,
        transcriptRecords: (signed.entries ?? []).map(e => ({
          exchangeId: e.exchangeId,
          request: { origin: ORIGIN },
        })),
      },
    }
  }

  test('host-stamped custody classes take the custody route; AuthZ keeps its path', () => {
    const { proof } = stampedProof()
    // query_differential classes (incl. sqli_error / nosqli) confirm only from host boolean pair custody.
    for (const cls of ['sqli_boolean', 'sqli_error', 'nosqli', 'blind_time_sqli'])
      assert.equal(scriptProofAdjudicationTrigger(proof, cls), 'non_authz_custody_class', cls)
    assert.equal(scriptProofAdjudicationTrigger(proof, 'tenancy_canary'), 'claims_missing')
    // compute_expr classes confirm only from host expression stamps, so they always take the custody route.
    assert.equal(scriptProofAdjudicationTrigger(proof, 'ssti'), 'non_authz_custody_class')
    const receiptRejected = {
      ...proof,
      verdict: { ...proof.verdict, reason: 'receipt_unbuildable' },
    }
    assert.equal(
      scriptProofAdjudicationTrigger(receiptRejected, 'sqli_boolean'),
      null,
      'a kernel receipt verdict stays final',
    )
  })

  test('wired when the host pair is valid (origins backfilled from host records), fail-closed on the clean twin', () => {
    for (const stripOrigins of [false, true]) {
      const { proof, runId } = stampedProof({ stripOrigins })
      const adj = adjudicateScriptProofTranscript({ proof, runId, vulnClassHint: 'sqli_boolean' })
      assert.equal(adj?.confirmed, true, `stripOrigins=${stripOrigins}: ${adj?.reason}`)
      assert.equal(adj?.adjudicatorPath, 'v8_family_kernel')
      assert.equal(adj?.receiptRow?.receipt.target.origin, ORIGIN)
    }
    const hardened = stampedProof({ hardened: true })
    const adj = adjudicateScriptProofTranscript({
      proof: hardened.proof,
      runId: hardened.runId,
      vulnClassHint: 'sqli_boolean',
    })
    assert.equal(adj?.confirmed, false)
    assert.equal(adj?.receiptRow, undefined)
    assert.ok(adj?.rejectedBy)
  })
})
