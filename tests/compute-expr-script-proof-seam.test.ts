/**
 * `compute_expr` (`ssti` / `cmdi` / `code_eval`) script-proof seam: class-aware hints, host injection arm shaping, and
 * host-minted expression custody over the real verify RPC seam.
 *
 * Live failure class (XWiki template-rendering endpoint, DeepSeek V4.1 Flash, `verify_finding` with `oracle: "ssti"`):
 *   1. Rejections taught the AuthZ helpers or an opaque "Adjust the ssti script reproducer" sentence instead of the
 *      exact `ctx.prove.injection` call; free-form labels (`template_injection`, `expression_eval`) got no class hint.
 *   2. `ctx.prove.injection` dropped shared top-level route/method/persona fields, object `query` arms, and bare-object
 *      arms, and a probe without `{{expr}}` silently fell through to the generic impact check ("No failing probe arm").
 *   3. Claim-less `ssti` transcripts were judged by the generic single-hop receipt path instead of the host-stamped
 *      `compute_expr` custody kernel.
 * The vulnerable twin must confirm; literal-rendering, raw-echo, empty-control, missing-placeholder, unstamped and
 * HTTP-500 cases must reject (0 FP). The probe is a bounded host-minted `a*b` arithmetic canary inside the twin's own
 * toy `[[ ]]` delimiters; no response or reason may carry a host-minted product or operand.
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
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { scriptNonAuthzCustodyOracleFor } from '../src/server/verify/adjudicator/script-nonauthz-custody.ts'
import { adjudicateScriptProofTranscript } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { bugClassFromVulnClassHint } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  nonAuthzFamilyScriptHint,
  normalizeComputeExprAlias,
} from '../src/server/verify/compiler/non-authz-script-hints.ts'
import {
  INJECTION_EXAMPLE_ARGS,
  INJECTION_SCRIPT_EXAMPLE,
  shapeInjectionArgs,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  checkArmIdentityParity,
  normalizeArmTarget,
  paramMapFromArmArgs,
} from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import {
  nonAuthzScriptUsageHint,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'org_a_member'
const SECRET = 'tok-cx-seam-org-a-member'
const RENDER = '/xwiki/bin/view/Main/Render'
const BATCH = '/xwiki/rest/render-batch'
const EXPR_RE = /\[\[(\d+)\*(\d+)\]\]/g
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']
const ORIGIN = 'http://127.0.0.1:9'

type Twin = 'vulnerable' | 'literal' | 'echo' | 'error500'

/** Toy rendering twin: `vulnerable` evaluates `[[a*b]]`, `literal` escapes it, `echo` reflects it, `error500` 500s on it. */
async function startRenderApp(twin: Twin) {
  const seen = { requests: 0, products: [] as string[], operands: [] as string[] }
  const render = (value: string): { status: number; text: string } => {
    for (const m of value.matchAll(EXPR_RE)) {
      seen.operands.push(m[1]!, m[2]!)
      seen.products.push(String(Number(m[1]) * Number(m[2])))
    }
    if (twin === 'vulnerable')
      return {
        status: 200,
        text: value.replace(EXPR_RE, (_m, a, b) => String(Number(a) * Number(b))),
      }
    if (twin === 'literal')
      return { status: 200, text: value.replaceAll('[', '&#91;').replaceAll(']', '&#93;') }
    if (twin === 'error500' && EXPR_RE.test(value)) return { status: 500, text: 'render error' }
    return { status: 200, text: value }
  }
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      seen.requests += 1
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`)
        return send(401, { error: 'unauthenticated' })
      const url = new URL(req.url ?? '/', 'http://x')
      if (url.pathname === RENDER && req.method === 'GET') {
        const out = render(url.searchParams.get('text') ?? '')
        return send(out.status, {
          page: 'Render',
          lang: url.searchParams.get('lang'),
          html: `<p>${out.text}</p>`,
        })
      }
      if (url.pathname === BATCH && req.method === 'POST') {
        let items: Array<{ text?: unknown }> = []
        try {
          items = JSON.parse(raw) as Array<{ text?: unknown }>
        } catch {
          return send(400, { error: 'bad_json' })
        }
        const outs = items.map(i => render(String(i.text ?? '')))
        const status = outs.find(o => o.status !== 200)?.status ?? 200
        return send(status, { rendered: outs.map(o => o.text) })
      }
      return send(404, {})
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    seen,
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

type ScriptStep = (
  rpc: (op: string, args: Record<string, unknown>) => Promise<RpcResult>,
  origin: string,
) => Promise<void>

/**
 * The staged SDK's claim selection (`effectiveClaims`): ok proof claims win; otherwise the last failed proof's claims
 * explain the rejection. A proof that returns `claims: []` records nothing (=> `claims_missing`).
 */
function sdkClaims(results: readonly RpcResult[]): unknown[] {
  const ok: unknown[] = []
  let failed: unknown[] = []
  for (const r of results) {
    const claims = Array.isArray(r.result?.claims) ? (r.result.claims as unknown[]) : []
    if (claims.length === 0) continue
    if (r.ok && r.result?.ok !== false) ok.push(...claims)
    else failed = claims
  }
  return ok.length > 0 ? ok : failed
}

function scriptBackend(
  origin: string,
  steps: ScriptStep,
  results: RpcResult[],
  dropClaims: boolean,
): WorkerBackend {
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
            result: {
              title: 'render endpoint evaluated-expression differential',
              nonce,
              claims: dropClaims ? [] : sdkClaims(results),
            },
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

async function runScript(
  twin: Twin,
  steps: ScriptStep,
  opts: { vulnClass?: string; dropClaims?: boolean } = {},
) {
  const vulnClass = opts.vulnClass ?? 'ssti'
  const app = await startRenderApp(twin)
  try {
    const personas = personasFor(app.origin)
    const runId = `run-cx-seam-${twin}-${Math.random().toString(16).slice(2, 10)}`
    const results: RpcResult[] = []
    const classHint = nonAuthzScriptUsageHint(vulnClass)
    const proof = await runAgentScriptProof({
      script: '// reproducer executed by the fake backend',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: scriptBackend(app.origin, steps, results, opts.dropClaims === true),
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
    return { proof, adj, results, seen: app.seen }
  } finally {
    await app.close()
  }
}

/** XWiki-shaped call: shared top-level GET route + persona, bare-object arms promoted to the query. */
const sharedGetArms: ScriptStep = async rpc => {
  await rpc('prove.injection', {
    vulnClass: 'ssti',
    method: 'GET',
    path: RENDER,
    persona: PERSONA,
    control: { lang: 'en', text: 'kovo' },
    probe: { lang: 'en', text: '[[{{expr}}]]' },
  })
}

/** POST JSON-array body arms (`body:[0].text` is the single differing slot). */
const jsonArrayArms: ScriptStep = async rpc => {
  await rpc('prove.injection', {
    vulnClass: 'ssti',
    method: 'POST',
    path: BATCH,
    persona: PERSONA,
    control: { json: [{ text: 'kovo' }] },
    probe: { json: [{ text: '[[{{expr}}]]' }] },
  })
}

const injectionOf = (results: readonly RpcResult[]) => {
  const r = results.find(x => x.result && 'rejectedBy' in x.result)
  assert.ok(r?.ok, `prove.injection RPC answered: ${r?.error ?? ''}`)
  return r.result!
}

/** No host-minted product or operand may appear in any reason / hint the worker sees. */
function assertOperandFree(
  text: string,
  seen: { products: string[]; operands: string[] },
  label: string,
): void {
  for (const n of [...seen.products, ...seen.operands])
    assert.equal(text.includes(n), false, `${label}: never leaks a host-minted number`)
}

describe('compute_expr hints and class aliases never teach an AuthZ helper', () => {
  test('ssti / cmdi / code_eval and free-form aliases render the exact ctx.prove.injection example (<= 320 chars)', () => {
    const expected: Record<string, string> = {
      ssti: 'ssti',
      cmdi: 'cmdi',
      code_eval: 'code_eval',
      template_injection: 'ssti',
      template_expression: 'ssti',
      'Template-Expression-Eval': 'ssti',
      expression_eval: 'code_eval',
      command_injection: 'cmdi',
    }
    for (const [cls, oracle] of Object.entries(expected)) {
      const hint = nonAuthzScriptUsageHint(cls)
      assert.ok(hint, cls)
      assert.ok(
        hint.includes(INJECTION_SCRIPT_EXAMPLE),
        `${cls}: renders the exact injection example`,
      )
      assert.ok(
        hint.includes(`oracle: "${oracle}"`) && hint.includes(`vulnClass: '${oracle}'`),
        `${cls} -> ${oracle}`,
      )
      for (const h of ['{{expr}}', 'benign literal', 'a*b'])
        assert.ok(hint.includes(h), `${cls}: names ${h}`)
      for (const authz of AUTHZ_HELPERS)
        assert.equal(hint.includes(authz), false, `${cls}: never ${authz}`)
      assert.ok(hint.length <= 320, `${cls}: ${hint.length} chars`)
    }
    assert.equal(normalizeComputeExprAlias('template_injection'), 'ssti')
    assert.equal(normalizeComputeExprAlias('expression-eval'), 'code_eval')
    assert.equal(normalizeComputeExprAlias('command injection'), 'cmdi')
    assert.equal(normalizeComputeExprAlias('sqli_boolean'), null)
  })

  test('compute_expr classes and aliases take the host-stamped custody route; other classes keep their paths', () => {
    for (const [cls, oracle] of [
      ['ssti', 'ssti'],
      ['cmdi', 'cmdi'],
      ['code_eval', 'code_eval'],
      ['template_injection', 'ssti'],
      ['Expression-Eval', 'code_eval'],
    ] as const)
      assert.equal(scriptNonAuthzCustodyOracleFor(cls), oracle, cls)
    for (const cls of ['sqli_boolean', 'sqli_error', 'nosqli'] as const)
      assert.equal(scriptNonAuthzCustodyOracleFor(cls), cls)
    for (const cls of ['tenancy_canary', 'xss_reflected', '', null])
      assert.equal(scriptNonAuthzCustodyOracleFor(cls), null, String(cls))
    for (const cls of [
      'code_eval',
      'template_expression',
      'expression_eval',
      'ssti',
      'template_injection',
    ])
      assert.equal(bugClassFromVulnClassHint(cls), 'injection_file_read', cls)
  })

  test('a vulnClass-less ctx.prove.injection script routes to its compute_expr oracle; declared classes still win', () => {
    assert.equal(scriptProveVulnClass('await ctx.prove.injection({ control, probe })'), 'ssti')
    assert.equal(
      scriptProveVulnClass(
        "await ctx.prove.injection({ expressionFamily: 'cmdi', control, probe })",
      ),
      'cmdi',
    )
    assert.equal(
      scriptProveVulnClass(
        "await ctx.prove.injection({ expressionFamily: 'expression', control, probe })",
      ),
      'code_eval',
    )
    assert.equal(
      scriptProveVulnClass(
        "await ctx.prove.injection({ vulnClass: 'template_injection', control, probe })",
      ),
      'template_injection',
    )
    assert.equal(scriptProveVulnClass("await ctx.prove.isolation({ vulnClass: 'bfla' })"), 'bfla')
    assert.equal(scriptProveVulnClass('await ctx.http.get("/x")'), undefined)
  })

  test('script rejections carry the class hint instead of an opaque "Adjust the <oracle> script reproducer" sentence', async () => {
    const verdict = await verifyNonAuthzFinding({
      oracle: 'ssti',
      factLog: new HostFactLog({ runId: 'run-cx-hint' }),
      exchangeIds: [],
      script: 'await ctx.prove.injection({ control, probe })',
      runScriptProof: async () => ({
        confirmed: false,
        reason: 'Claims did not survive transcript re-check',
      }),
    })
    assert.equal(verdict.verified, false)
    if (verdict.verified) return
    assert.equal(verdict.nextHint, nonAuthzFamilyScriptHint('compute_expr', 'ssti'))
    assert.equal(verdict.nextHint.includes('Adjust the'), false)
    assert.equal(verdict.reason, 'Claims did not survive transcript re-check')

    let routed: string | undefined
    const viaTool = await executeVerifyFinding(
      { script: "await ctx.prove.injection({ method: 'GET', path: '/x', control, probe })" },
      {
        factLog: new HostFactLog({ runId: 'run-cx-hint' }),
        personas: new Map(),
        transport: {} as never,
        runScriptProof: async input => {
          routed = input.vulnClass
          return { confirmed: false, reason: 'Claims did not survive transcript re-check' }
        },
      },
    )
    assert.equal(routed, 'ssti', 'omitted oracle is inferred from ctx.prove.injection')
    assert.equal(viaTool.verified, false)
    if (viaTool.verified) return
    assert.equal(
      viaTool.nextHint,
      nonAuthzScriptUsageHint('ssti'),
      'class hint before the AuthZ default',
    )
  })
})

describe('prove.injection host arm shaping', () => {
  const shaped = (args: Record<string, unknown>) => {
    const out = shapeInjectionArgs(args)
    if (!out.ok) assert.fail(out.error)
    return {
      control: normalizeArmTarget(ORIGIN, out.args.control),
      probe: normalizeArmTarget(ORIGIN, out.args.probe),
    }
  }

  test('shared top-level GET request + bare scalar arms become query arms with one differing slot', () => {
    for (const args of [
      {
        method: 'GET',
        path: RENDER,
        persona: PERSONA,
        control: { lang: 'en', text: 'kovo' },
        probe: { lang: 'en', text: 'P' },
      },
      {
        url: RENDER,
        as: PERSONA,
        controlArm: { query: { lang: 'en', text: 'kovo' } },
        variant: { query: { lang: 'en', text: 'P' } },
      },
      {
        route: RENDER,
        as_persona: PERSONA,
        control: { query: { lang: 'en', text: 'kovo' } },
        probeArm: { query: { lang: 'en', text: 'P' } },
      },
      {
        control: { path: RENDER, persona: PERSONA, query: { lang: 'en', text: 'kovo' } },
        probe: { path: `${RENDER}?lang=en`, persona: PERSONA, query: { text: 'P' } },
      },
    ]) {
      const { control, probe } = shaped(args as Record<string, unknown>)
      assert.equal(control.method, 'GET')
      assert.equal(control.persona, PERSONA)
      assert.equal(probe.persona, PERSONA)
      const parity = checkArmIdentityParity(ORIGIN, control, probe)
      assert.deepEqual(parity, { ok: true, differingParam: 'text' })
      assert.equal(paramMapFromArmArgs(control).text, 'kovo')
      assert.equal(paramMapFromArmArgs(probe).lang, 'en')
    }
  })

  test('POST bare-object arms become JSON bodies; controlBody / probeBody inherit the shared route', () => {
    for (const args of [
      {
        method: 'POST',
        path: BATCH,
        persona: PERSONA,
        control: { text: 'kovo' },
        probe: { text: 'P' },
      },
      {
        method: 'POST',
        endpoint: BATCH,
        persona: PERSONA,
        controlBody: { text: 'kovo' },
        probeBody: { text: 'P' },
      },
      {
        method: 'POST',
        path: BATCH,
        persona: PERSONA,
        control: { target: BATCH, options: { body: { text: 'kovo' } } },
        probe: { json: { text: 'P' } },
      },
    ]) {
      const { control, probe } = shaped(args as Record<string, unknown>)
      assert.equal(control.method, 'POST')
      assert.equal(control.path, BATCH)
      assert.deepEqual(JSON.parse(String(control.body)), { text: 'kovo' })
      assert.deepEqual(checkArmIdentityParity(ORIGIN, control, probe), {
        ok: true,
        differingParam: 'body:text',
      })
    }
  })

  test('JSON-array bodies flatten to body:[i] slots like the host request-param extractor', () => {
    const { control, probe } = shaped({
      method: 'POST',
      path: BATCH,
      persona: PERSONA,
      control: { json: [{ text: 'kovo', lang: 'en' }] },
      probe: { json: [{ text: 'P', lang: 'en' }] },
    })
    assert.deepEqual(paramMapFromArmArgs(control), {
      'body:[0].text': 'kovo',
      'body:[0].lang': 'en',
    })
    assert.deepEqual(checkArmIdentityParity(ORIGIN, control, probe), {
      ok: true,
      differingParam: 'body:[0].text',
    })
  })

  test('object query values are URL-encoded and appended (scalars and scalar arrays only)', () => {
    const arm = normalizeArmTarget(ORIGIN, {
      path: '/s?page=1',
      query: { q: 'a b&c', tag: ['x', 2], skip: { nested: 1 } },
    })
    assert.equal(arm.path, '/s?page=1&q=a+b%26c&tag=x&tag=2')
    assert.equal(normalizeArmTarget(ORIGIN, { path: '/s', query: 'raw-string-ignored' }).path, '/s')
  })

  test('missing arms name the received keys, the aliases and the exact example', () => {
    const out = shapeInjectionArgs({ method: 'GET', path: RENDER, payload: 'x' })
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.ok(out.error.includes('got keys [method, path, payload]'), out.error)
    assert.ok(out.error.includes('controlArm') && out.error.includes(INJECTION_SCRIPT_EXAMPLE))
  })

  test('the documented example shapes into one-slot GET arms with the host {{expr}} placeholder', () => {
    const { control, probe } = shaped({ ...INJECTION_EXAMPLE_ARGS })
    assert.equal(checkArmIdentityParity(ORIGIN, control, probe).ok, true)
    assert.ok(decodeURIComponent(String(probe.path)).includes('{{expr}}'))
  })
})

describe('compute_expr script proofs over the real verify RPC seam', () => {
  test('vulnerable twin: shared GET query arms confirm end to end through host-minted challenges', async () => {
    const { proof, results, seen } = await runScript('vulnerable', sharedGetArms)
    const inj = injectionOf(results)
    assert.equal(inj.ok, true, JSON.stringify(inj.missingEvidence))
    assert.equal(
      (inj.kernelCustody as { confirmed?: boolean }).confirmed,
      true,
      'compute_expr kernel',
    )
    assert.equal(seen.products.length, 2, 'two independent host-minted challenges')
    assert.equal(proof.verdict.confirmed, true, proof.verdict.detail)
    assert.equal(proof.receipt?.verification.confirmed, true, 'host receipt')
    assert.equal(
      JSON.stringify(inj.hostMintedChallenges).includes(seen.products[0]!),
      false,
      'no expectedOutput',
    )
  })

  test('vulnerable twin: JSON-array POST arms reach the compute_expr kernel on the body:[0] slot', async () => {
    // The final single-hop receipt for POST arms is settled by the receipt envelope's clean-replay rule (kernel-owned);
    // this seam owns arm shaping, the JSON-array slot, and the in-handler kernel custody.
    const { results, seen } = await runScript('vulnerable', jsonArrayArms)
    const inj = injectionOf(results)
    assert.equal(inj.ok, true, JSON.stringify(inj.missingEvidence))
    assert.equal(
      (inj.kernelCustody as { confirmed?: boolean }).confirmed,
      true,
      'compute_expr kernel',
    )
    assert.equal(seen.products.length, 2)
    const clean = injectionOf((await runScript('literal', jsonArrayArms)).results)
    assert.equal(clean.ok, false, 'literal twin: 0 FP')
  })

  test('claim-less transcript of a stamped differential is judged by the compute_expr custody kernel (TP + 0 FP)', async () => {
    const vuln = await runScript('vulnerable', sharedGetArms, { dropClaims: true })
    assert.equal(vuln.proof.verdict.reason, 'claims_missing')
    assert.equal(vuln.adj?.trigger, 'non_authz_custody_class')
    assert.equal(vuln.adj?.confirmed, true, vuln.adj?.reason)
    assert.equal(vuln.adj?.receiptRow?.receipt.vulnClass, 'ssti')
    for (const twin of ['literal', 'echo'] as const) {
      const clean = await runScript(twin, sharedGetArms, { dropClaims: true })
      assert.equal(clean.adj?.trigger, 'non_authz_custody_class', twin)
      assert.equal(clean.adj?.confirmed, false, `${twin}: 0 FP`)
      assert.equal(clean.adj?.receiptRow, undefined)
      assert.ok((clean.adj?.recoveryHint ?? '').includes(INJECTION_SCRIPT_EXAMPLE), twin)
    }
  })

  test('literal-rendering and raw-echo twins reject with an operand-free reason (0 FP)', async () => {
    for (const twin of ['literal', 'echo'] as const) {
      const { proof, adj, results, seen } = await runScript(twin, sharedGetArms)
      const inj = injectionOf(results)
      assert.equal(inj.ok, false, twin)
      assert.equal(inj.rejectedBy, 'injection_differential')
      assert.ok(
        (inj.missingEvidence as string[]).some(m => m.startsWith('kernel_custody:compute_expr:')),
        twin,
      )
      assert.match(String(inj.reason), /^Host-minted ssti expression differential not confirmed/)
      assertOperandFree(String(inj.reason), seen, twin)
      assert.equal(proof.verdict.confirmed, false, `${twin}: 0 FP`)
      assert.notEqual(proof.receipt?.verification.confirmed, true)
      assert.equal(adj?.confirmed ?? false, false)
    }
  })

  test('empty benign control fails fast before any probe is sent (claims: [])', async () => {
    const { proof, results, seen } = await runScript('vulnerable', async rpc => {
      await rpc('prove.injection', {
        vulnClass: 'ssti',
        method: 'GET',
        path: RENDER,
        persona: PERSONA,
        control: { lang: 'en', text: '' },
        probe: { lang: 'en', text: '[[{{expr}}]]' },
      })
    })
    const inj = injectionOf(results)
    assert.equal(inj.rejectedBy, 'compute_expr_control_literal_empty')
    assert.deepEqual(inj.claims, [])
    assert.deepEqual(inj.missingEvidence, ['benign_control_literal'])
    assert.equal(seen.requests, 0, 'no request reaches the target')
    assert.equal(proof.verdict.confirmed, false)
    assert.equal(proof.verdict.reason, 'claims_missing')
    assert.equal(
      proof.verdict.usageHint,
      nonAuthzScriptUsageHint('ssti'),
      'runner relays the class hint',
    )
  })

  test('a compute-expression probe without {{expr}} fails fast instead of falling through to the impact check', async () => {
    for (const [vulnClass, extra] of [
      ['ssti', {}],
      ['template_injection', {}],
      ['command_injection', {}],
      [undefined, { expressionFamily: 'ssti' }],
    ] as const) {
      const { proof, results, seen } = await runScript('vulnerable', async rpc => {
        await rpc('prove.injection', {
          ...(vulnClass ? { vulnClass } : {}),
          ...extra,
          method: 'GET',
          path: RENDER,
          persona: PERSONA,
          control: { text: 'kovo' },
          probe: { text: '[[7*7]]' },
        })
      })
      const inj = injectionOf(results)
      assert.equal(inj.rejectedBy, 'compute_expr_placeholder_missing', String(vulnClass))
      assert.deepEqual(inj.claims, [])
      assert.equal(String(inj.reason).includes('No failing probe arm'), false)
      assert.equal(seen.requests, 0, 'no request reaches the target')
      assert.equal(proof.verdict.confirmed, false)
    }
  })

  test('unstamped ctx.http transcript fails closed with the compute_expr custody gap, never "No confirmation rule"', async () => {
    const { proof, adj } = await runScript('vulnerable', async (rpc, origin) => {
      for (const text of ['kovo', '[[211*307]]', '[[401*503]]'])
        await rpc('http', {
          origin,
          method: 'GET',
          path: `${RENDER}?text=${encodeURIComponent(text)}`,
          persona: PERSONA,
        })
    })
    assert.equal(proof.verdict.reason, 'claims_missing')
    assert.ok(adj)
    assert.equal(adj.trigger, 'non_authz_custody_class')
    assert.equal(adj.confirmed, false, 'worker-chosen arithmetic never confirms (0 FP)')
    assert.equal(adj.rejectedBy, 'compute_expr_host_custody_missing')
    assert.equal(adj.reason.includes('No confirmation rule'), false, adj.reason)
    assert.ok((adj.recoveryHint ?? '').includes(INJECTION_SCRIPT_EXAMPLE), adj.recoveryHint ?? '')
  })

  test('HTTP-500 probes classify as probe_unhealthy with the redacted first-attempt failure surfaced (0 FP)', async () => {
    const { proof, results, seen } = await runScript('error500', sharedGetArms)
    const inj = injectionOf(results)
    assert.equal(inj.ok, false)
    assert.ok((inj.missingEvidence as string[]).includes('control_and_probe_2xx'))
    assertOperandFree(String(inj.reason), seen, 'error500')
    assert.equal(proof.verdict.confirmed, false)
    assert.equal(proof.verdict.reason, 'probe_unhealthy')
    assert.match(proof.verdict.detail, /First attempt: .*non-2xx status \(500\)/)
    assertOperandFree(proof.verdict.detail, seen, 'error500 detail')
  })
})
