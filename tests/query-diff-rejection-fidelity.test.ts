/**
 * Rejection fidelity for inline `query_differential` / `compute_expr` kernel custody (`ctx.prove.booleanDiff` /
 * `ctx.prove.injection`) and zero-exchange booleanDiff preflights.
 *
 * Failure class: a kernel custody rejection still emitted its claim, so the script settled as a generic
 * `oracle_failed` (`structural_diff` / `host_evaluated_expression`) and the kernel's exact reasonCode was erased; and
 * zero-exchange preflight rejections either leaked into later scripts (rejector missing from the drain set) or lost
 * their actionable hint behind `claims_missing` boilerplate.
 *   (a) a rejected custody verdict records no claim and Mode D settles with the EXACT kernel reasonCode + recovery hint;
 *   (b) every zero-exchange preflight rejector is drained once reported (zero stale-rejection leakage);
 *   (c) the drained preflight's actionable hint reaches the caller verbatim (never truncated).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import {
  adjudicateScriptProofTranscript,
  scriptAdjudicationRejectCodes,
  scriptPreflightReason,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { nonAuthzScriptUsageHint } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { BooleanDiffPreflightRejection } from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import {
  consumeBooleanDiffPreflightRejection,
  rejectDifferential,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  kernelCustodyRejectionToken,
  parseKernelCustodyRejectionToken,
} from '../src/server/verify/inline/verify-prove-handlers-differential.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const PERSONA = 'org_a_member'
const SECRET = 'tok-qd-fidelity-member'
const RENDER = '/render'
const EXPR_RE = /\[\[(\d+)\*(\d+)\]\]/g
/** verify-runner's code-shaped preflight token contract (`PREFLIGHT_REJECTED_BY_RE`). */
const RELAY_TOKEN_RE = /^[a-z][a-z0-9_]{1,47}$/

const QUERY_DIFF_CODES = [
  'malformed_input',
  'input_over_cap',
  'duplicate_exchange',
  'route_mismatch',
  'same_request_arms',
  'true_arm_replays_baseline',
  'baseline_error',
  'identical_error_envelopes',
  'true_not_baseline_equivalent',
  'identical_true_false',
  'volatile_only_divergence',
  'non_repeatable_pair',
  'false_arm_unstable',
  'false_arm_error',
  'false_arm_not_error',
] as const
const COMPUTE_EXPR_CODES = [
  'malformed_input',
  'input_over_cap',
  'duplicate_exchange',
  'challenge_trivial',
  'challenge_product_mismatch',
  'challenge_not_distinct',
  'route_mismatch',
  'control_not_prior',
  'answer_in_request',
  'challenge_not_sent',
  'control_lacks_literal',
  'control_not_ok',
  'probe_not_ok',
  'answer_in_benign_control',
  'raw_expression_echoed',
  'stale_answer_cross_talk',
  'challenge_unsolved',
  'single_challenge_only',
  'origin_mismatch',
  'order_violation',
  'inert_control_missing',
  'inert_control_evaluated',
  'answer_in_baseline',
  'eval_request_carries_expr',
  'operand_outside_expr',
] as const

const outcome = (family: NonAuthzCustodyOutcome['family'], reasonCode: string, confirmed = false) =>
  ({
    family,
    oracle: family,
    confirmed,
    reasonCode,
    reason: reasonCode,
    witnessId: null,
    missingEvidence: [],
  }) as const

const stubHost = (runId: string): ProveHandlerHost => ({
  runId,
  transcript: new TranscriptStore(undefined, { runId }),
  defaultOrigin: ORIGIN,
  canaryBroker: undefined,
  runHttpExchange: async () => {
    throw new Error('unused')
  },
  runOob: async () => ({}),
  runRace: async () => ({}),
  scrubRecord: v => v,
})

const view = (verdict: ScriptProofTranscriptView['verdict']): ScriptProofTranscriptView => ({
  verdict,
  receipt: null,
  compositeReceipt: null,
  hostTranscript: { entries: [] },
  transcriptRecords: [],
})

describe('inline kernel custody token: exact reasonCode survives the SDK preflight relay', () => {
  test('every query_differential / compute_expr code round-trips within the relay token contract', () => {
    for (const [family, codes] of [
      ['query_differential', QUERY_DIFF_CODES],
      ['compute_expr', COMPUTE_EXPR_CODES],
    ] as const) {
      for (const code of codes) {
        const token = kernelCustodyRejectionToken(outcome(family, code))
        assert.ok(token && RELAY_TOKEN_RE.test(token), `${family}:${code} -> ${token}`)
        assert.deepEqual(parseKernelCustodyRejectionToken(token), { family, reasonCode: code })
      }
    }
    assert.equal(
      kernelCustodyRejectionToken(outcome('query_differential', 'confirmed', true)),
      null,
    )
    assert.equal(kernelCustodyRejectionToken(outcome('timing_dose', 'flat_dose')), null)
    assert.equal(kernelCustodyRejectionToken(null), null)
    assert.equal(parseKernelCustodyRejectionToken('boolean_base_mismatch'), null)
  })

  test('a real query_differential kernel rejection keeps its exact code end to end', () => {
    let seq = 0
    const ex = (id: string, q: string) => ({
      exchangeId: id,
      seq: ++seq,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/items?q=${q}`,
      status: 200,
      requestHeaders: null,
      requestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }),
    })
    const k = dispatchNonAuthzCustody({
      family: 'query_differential',
      input: {
        vulnClass: 'sqli_boolean',
        baseline: ex('b', 'base'),
        pair1: { trueStep: ex('t1', 'true1'), falseStep: ex('f1', 'false1') },
        pair2: { trueStep: ex('t2', 'true2'), falseStep: ex('f2', 'false2') },
      },
    })
    assert.equal(k.confirmed, false)
    const token = kernelCustodyRejectionToken(k)!
    const adj = adjudicateScriptProofTranscript({
      proof: view({
        confirmed: false,
        reason: 'claims_missing',
        rejectedBy: k.reasonCode,
        missingEvidence: [token],
      }),
      runId: 'run-qd-fidelity-real-kernel',
      vulnClassHint: 'sqli_boolean',
    })
    assert.equal(adj?.trigger, 'inline_kernel_custody')
    assert.equal(adj?.confirmed, false)
    assert.equal(adj?.rejectedBy, k.reasonCode)
    assert.equal(adj?.oracleId, 'query_differential')
    assert.equal(scriptAdjudicationRejectCodes(adj!).failedStage, k.reasonCode)
  })

  test('the adjudicated rejection carries the exact code, a code-specific hint and never confirms', () => {
    for (const code of [
      'true_not_baseline_equivalent',
      'false_arm_error',
      'volatile_only_divergence',
    ] as const) {
      const adj = adjudicateScriptProofTranscript({
        proof: view({
          confirmed: false,
          reason: 'oracle_failed',
          rejectedBy: 'structural_diff',
          missingEvidence: ['stable_variant_delta', `qdiff_kernel_${code}`],
        }),
        runId: 'run-qd-fidelity-codes',
        vulnClassHint: 'sqli_boolean',
      })
      assert.equal(adj?.rejectedBy, code)
      assert.equal(adj?.confirmed, false)
      assert.equal(adj?.receiptRow, undefined)
      const classHint = nonAuthzScriptUsageHint('sqli_boolean')!
      assert.ok(adj?.recoveryHint?.endsWith(classHint), code)
      assert.ok((adj?.recoveryHint?.length ?? 0) > classHint.length, `${code}: code-specific hint`)
    }
    // A host receipt that already confirmed is never re-judged by a relayed token.
    const confirmedProof = {
      ...view({
        confirmed: true,
        reason: 'confirmed',
        missingEvidence: ['qdiff_kernel_identical_true_false'],
      }),
      receipt: { verification: { confirmed: true } },
    }
    assert.equal(
      adjudicateScriptProofTranscript({ proof: confirmedProof, runId: 'run-qd-fidelity-ok' }),
      null,
    )
  })
})

describe('zero-exchange booleanDiff preflight: drained once, hint unclipped', () => {
  const NEW_REJECTORS = [
    'captured_slot_not_found',
    'arm_server_error',
    'arm_client_error',
    'structural_diff',
  ] as const

  test('every zero-exchange preflight rejector drains with zero stale-rejection leakage', async () => {
    for (const rb of NEW_REJECTORS) {
      const runId = `run-qd-fidelity-drain-${rb}`
      try {
        rejectDifferential(stubHost(runId), 'boolean', rb, rb, `${rb} preflight`, null)
        const out = adjudicateScriptProofTranscript({
          proof: view({ confirmed: false, reason: 'claims_missing', rejectedBy: rb }),
          runId,
          vulnClassHint: 'sqli_boolean',
        })
        assert.equal(out, null, rb)
        assert.equal(consumeBooleanDiffPreflightRejection(runId, []), null, `${rb}: no stale leak`)
      } finally {
        await disposeRunScope(runId)
      }
    }
  })

  test('the drained preflight hint is surfaced verbatim (no truncation)', async () => {
    const runId = 'run-qd-fidelity-hint'
    const hint =
      `Fix: ${'pass an explicit booleanStyle matching the sink quoting context; '.repeat(8)}`.trim()
    assert.ok(hint.length > 400)
    try {
      rejectDifferential(
        stubHost(runId),
        'boolean',
        'arm_server_error',
        'arm_server_error',
        'all styles 5xx',
        null,
        undefined,
        { hint },
      )
      const drained: BooleanDiffPreflightRejection[] = []
      const out = adjudicateScriptProofTranscript({
        proof: view({ confirmed: false, reason: 'claims_missing', rejectedBy: 'arm_server_error' }),
        runId,
        onPreflightDrained: r => drained.push(r),
      })
      assert.equal(out, null)
      assert.equal(drained.length, 1)
      assert.equal(drained[0]!.hint, hint)
      assert.equal(drained[0]!.reason, 'all styles 5xx')
      assert.equal(consumeBooleanDiffPreflightRejection(runId, []), null)
    } finally {
      await disposeRunScope(runId)
    }
  })

  test('scriptPreflightReason returns the exact rejector line, never boilerplate', () => {
    const stderrPreview =
      'log line\nkovo_verify: preflight[arm_client_error]: every style 4xx. Fix: pass booleanBase\nmore'
    assert.equal(
      scriptPreflightReason({
        confirmed: false,
        reason: 'claims_missing',
        rejectedBy: 'arm_client_error',
        stderrPreview,
      }),
      'every style 4xx. Fix: pass booleanBase',
    )
    assert.equal(
      scriptPreflightReason({
        confirmed: false,
        reason: 'claims_missing',
        rejectedBy: 'structural_diff',
        stderrPreview,
      }),
      null,
    )
  })
})

/** Toy render endpoint: `literal` escapes the host expression, `echo` reflects it, `vulnerable` evaluates it. */
async function startRenderApp(twin: 'vulnerable' | 'literal' | 'echo') {
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`)
        return send(401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://x')
      if (url.pathname !== RENDER) return send(404, {})
      const text = url.searchParams.get('text') ?? ''
      const out =
        twin === 'vulnerable'
          ? text.replace(EXPR_RE, (_m, a, b) => String(Number(a) * Number(b)))
          : twin === 'literal'
            ? text.replaceAll('[', '&#91;').replaceAll(']', '&#93;')
            : text
      return send(200, { page: 'Render', html: `<p>${out}</p>` })
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

type RpcResult = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcOnSocket(
  socketPath: string,
  token: string,
  nonce: string,
  op: string,
  args: Record<string, unknown>,
) {
  return new Promise<RpcResult>((resolve, reject) => {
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
        res.on('data', c => (data += c))
        res.on('end', () => resolve(JSON.parse(data) as RpcResult))
      },
    )
    req.on('error', reject)
    req.end(payload)
  })
}

/**
 * Mirror of the staged SDK's settle/normalize relay: ok claims win, else the last failed claims; a claim-less
 * `ok: false` proof becomes the structured preflight (`rejectedBy`, `evidence.missingEvidence`, stderr line).
 */
function sdkResult(
  nonce: string,
  results: readonly RpcResult[],
): VerifyScriptResult['result'] & object {
  const ok: unknown[] = []
  let failed: unknown[] = []
  let pf: { rejectedBy: string; reason: string; missing: string[] } | null = null
  for (const r of results) {
    const res = r.result ?? {}
    const claims = Array.isArray(res.claims) ? (res.claims as unknown[]) : []
    if (claims.length > 0) {
      if (res.ok !== false) ok.push(...claims)
      else failed = claims
      continue
    }
    if (res.ok === false && typeof res.rejectedBy === 'string') {
      const reason = [res.reason, res.hint].find(
        (v): v is string => typeof v === 'string' && v.length > 0,
      )
      const missing = Array.isArray(res.missingEvidence) ? (res.missingEvidence as string[]) : []
      pf = { rejectedBy: res.rejectedBy, reason: reason ?? res.rejectedBy, missing }
    }
  }
  const claims = ok.length > 0 ? ok : failed
  const base = { title: 'render endpoint expression differential', nonce, claims }
  return claims.length === 0 && pf
    ? {
        ...base,
        error: `preflight[${pf.rejectedBy}]: ${pf.reason}`,
        rejectedBy: pf.rejectedBy,
        evidence: { missingEvidence: pf.missing },
      }
    : base
}

function scriptBackend(origin: string, results: RpcResult[]): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(_id, _signal, opts): Promise<WorkerSession> {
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
          results.push(
            await rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, 'prove.injection', {
              vulnClass: 'ssti',
              method: 'GET',
              path: `${origin}${RENDER}`,
              persona: PERSONA,
              control: { query: { text: 'kovo' } },
              probe: { query: { text: '[[{{expr}}]]' } },
            }),
          )
          const result = sdkResult(nonce, results)
          const err =
            typeof (result as { error?: unknown }).error === 'string'
              ? (result as { error: string }).error
              : ''
          return {
            runtime: 'ts',
            result,
            stdout: '',
            stderr: err ? `kovo_verify: ${err}\n` : '',
            exitCode: 0,
            durationMs: 5,
            timedOut: false,
          }
        },
        async close() {},
      }
    },
  }
}

async function runInjection(twin: 'vulnerable' | 'literal' | 'echo') {
  const app = await startRenderApp(twin)
  const runId = `run-qd-fidelity-cx-${twin}-${Math.random().toString(16).slice(2, 10)}`
  try {
    const persona = {
      id: `persona-${PERSONA}`,
      handle: PERSONA,
      roleLabel: 'member',
      privilege: 'member',
      tenantRef: 'org-a',
      originAllowlist: [app.origin],
      authKind: 'bearer',
      headerName: null,
      secret: SECRET,
      canaryMarkers: [],
    } as unknown as ResolvedPersona
    const personas = new Map([[PERSONA, persona]])
    const grant: Grant = {
      canRead: o => o.startsWith(app.origin),
      audit: () => undefined,
      allowLocalLab: true,
      maxRpsPerOrigin: 300,
      tier: 3,
      isStateChangeApproved: () => true,
      personas,
    }
    const results: RpcResult[] = []
    const proof = await runAgentScriptProof({
      script: '// reproducer executed by the fake backend',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant,
      backend: scriptBackend(app.origin, results),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(20_000),
    })
    const adj = adjudicateScriptProofTranscript({ proof, runId, personas, vulnClassHint: 'ssti' })
    return { proof, adj, inj: results[0]!.result! }
  } finally {
    await app.close()
    await disposeRunScope(runId)
  }
}

describe('ctx.prove.injection kernel rejection settles with the exact compute_expr reasonCode (TP + 0 FP)', () => {
  test('literal / echo twins: no claim, exact kernel code + recovery hint instead of generic oracle_failed', async () => {
    for (const twin of ['literal', 'echo'] as const) {
      const { proof, adj, inj } = await runInjection(twin)
      const code = (inj.kernelCustody as { reasonCode: string }).reasonCode
      assert.equal(inj.ok, false, twin)
      assert.deepEqual(inj.claims, [], `${twin}: a kernel-rejected differential records no claim`)
      assert.ok((inj.missingEvidence as string[]).includes(`cexpr_kernel_${code}`), twin)
      assert.equal(proof.verdict.confirmed, false, `${twin}: 0 FP`)
      assert.notEqual(proof.verdict.reason, 'oracle_failed', twin)
      assert.equal(adj?.trigger, 'inline_kernel_custody', twin)
      assert.equal(adj?.confirmed, false, twin)
      assert.equal(adj?.rejectedBy, code, twin)
      assert.equal(adj?.exchangeIds.length, 2, `${twin}: cites both host-stamped challenge probes`)
      assert.equal(scriptAdjudicationRejectCodes(adj!).failedStage, code, twin)
      assert.ok(adj?.reason.includes(`(kernel: ${code})`), `${twin}: ${adj?.reason}`)
      assert.ok(adj?.recoveryHint?.includes(nonAuthzScriptUsageHint('ssti')!), twin)
    }
  })

  test('vulnerable twin keeps its claim and is never routed to the rejection path', async () => {
    const { adj, inj } = await runInjection('vulnerable')
    assert.equal(inj.ok, true, JSON.stringify(inj.missingEvidence))
    assert.equal((inj.claims as unknown[]).length, 1)
    assert.notEqual(adj?.trigger, 'inline_kernel_custody')
  })
})
