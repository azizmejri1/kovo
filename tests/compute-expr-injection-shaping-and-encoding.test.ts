/**
 * Host-side `ctx.prove.injection` ergonomic shaping, placeholder canonicalization, query-`#` encoding,
 * key-replacing `withQueryObject`, and fail-closed dispatch-guard alignment (unit + hermetic vulnerable vs.
 * 0-FP clean-twin loopback over the real verify RPC seam and untouched confirmation kernel).
 *
 * Strictly generic synthetic fixtures only (R2/R4 clean).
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
import { computeExprProveRecipe } from '../src/server/engine/swarm-unit-planning.ts'
import type {
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { nonAuthzScriptUsageHint } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { shapeInjectionArgs } from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  canonicalizeExpressionPlaceholders,
  encodeQueryHashInPath,
} from '../src/server/verify/inline/injection-arg-shaping.ts'
import {
  checkArmIdentityParity,
  normalizeArmTarget,
  paramMapFromArmArgs,
} from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STATIC_ORIGIN = 'http://127.0.0.1:9'
const ROUTE = '/app/get/SpaceA/DocEntry'
const PERSONA = 'reader_alpha'
const SECRET = 'tok-expr-shaping-reader-alpha'
const CALC_RE = /#calc\((\d+)\*(\d+)\)/g

type Twin = 'vulnerable' | 'literal' | 'echo'

function assertOperandFree(
  text: string,
  seen: { products: string[]; operands: string[] },
  tag: string,
): void {
  for (const val of [...seen.products, ...seen.operands]) {
    assert.equal(containsToken(text, val), false, `${tag}: leaked host-minted token`)
  }
}

/** Whole-token match: a 3-digit operand inside a random UUID or epoch-ms run is not a leak. */
function containsToken(text: string, val: string): boolean {
  const isWord = (ch: string | undefined) =>
    ch !== undefined &&
    ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'))
  for (let at = text.indexOf(val); at !== -1; at = text.indexOf(val, at + 1)) {
    if (!isWord(text[at - 1]) && !isWord(text[at + val.length])) return true
  }
  return false
}

/** Public challenge descriptors minus their random/clock fields (challengeId is a UUID stamp, mintedAtMs epoch-ms). */
function challengeShape(challenges: unknown): string {
  assert.ok(
    Array.isArray(challenges) && challenges.length === 2,
    'two public challenge descriptors',
  )
  return JSON.stringify(
    challenges.map(c => ({ ...(c as object), challengeId: '<id>', mintedAtMs: 0 })),
  )
}

/** Hermetic loopback twin modeling first-value-wins query parsing (`searchParams.get`). */
async function startCalcApp(twin: Twin) {
  const seen = {
    requests: 0,
    maxQCount: 0,
    products: [] as string[],
    operands: [] as string[],
  }
  const srv = createServer((req, res) => {
    seen.requests += 1
    if (req.headers.authorization !== `Bearer ${SECRET}`) {
      res.writeHead(401, { 'content-type': 'text/plain' })
      res.end('unauthorized')
      return
    }
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname !== ROUTE || req.method !== 'GET') {
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found')
      return
    }
    const qValues = url.searchParams.getAll('q')
    seen.maxQCount = Math.max(seen.maxQCount, qValues.length)
    // First-value-wins semantics matching Java Servlets / Go / Flask / FastAPI.
    const q = url.searchParams.get('q') ?? ''
    const fmt = url.searchParams.get('fmt') ?? ''
    for (const m of q.matchAll(CALC_RE)) {
      seen.operands.push(m[1]!, m[2]!)
      seen.products.push(String(Number(m[1]) * Number(m[2])))
    }
    let rendered = q
    if (fmt === 'feed') {
      if (twin === 'vulnerable') {
        rendered = q.replace(CALC_RE, (_m, a, b) => String(Number(a) * Number(b)))
      } else if (twin === 'literal') {
        rendered = q.replaceAll('#', '&#35;').replaceAll('(', '&#40;').replaceAll(')', '&#41;')
      }
    } else {
      rendered = `html:${q.replaceAll('#', '&#35;')}`
    }
    res.writeHead(200, { 'content-type': 'application/xml; charset=utf-8' })
    res.end(
      '<?xml version="1.0" encoding="UTF-8"?><feed><title>Documents</title>' +
        `<entry><summary>Rendered content: ${rendered}</summary></entry></feed>`,
    )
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
    roleLabel: 'reader',
    privilege: 'member',
    tenantRef: 'group-alpha',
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
    canRead: o => o === origin || o.startsWith(`${origin}/`),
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
        res.on('data', chunk => {
          data += chunk
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data) as RpcResult)
          } catch (err) {
            reject(err)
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
            const res = await rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, op, args)
            results.push(res)
            return res
          }
          await steps(rpc, origin)
          return {
            runtime: 'ts',
            result: { title: 'compute_expr shaping proof', nonce, claims: sdkClaims(results) },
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

async function runProof(twin: Twin, steps: ScriptStep) {
  const app = await startCalcApp(twin)
  try {
    const personas = personasFor(app.origin)
    const runId = `run-expr-shape-${twin}-${Math.random().toString(16).slice(2, 10)}`
    const results: RpcResult[] = []
    const usageHint = nonAuthzScriptUsageHint('ssti')
    const proof = await runAgentScriptProof({
      script: '// hermetic compute_expr shaping test',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: scriptBackend(app.origin, steps, results),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(20_000),
      ...(usageHint ? { usageHint } : {}),
    })
    return { proof, results, seen: app.seen }
  } finally {
    await app.close()
  }
}

function injectionOf(results: readonly RpcResult[]): Record<string, unknown> {
  const found = results.find(r => r.result && 'rejectedBy' in r.result)
  assert.ok(found?.ok, `prove.injection RPC failed: ${found?.error ?? 'missing result'}`)
  return found.result!
}

function shapeAndNormalize(args: Record<string, unknown>) {
  const shaped = shapeInjectionArgs(args)
  if (!shaped.ok) assert.fail(shaped.error)
  return {
    shaped: shaped.args,
    control: normalizeArmTarget(STATIC_ORIGIN, shaped.args.control),
    probe: normalizeArmTarget(STATIC_ORIGIN, shaped.args.probe),
  }
}

describe('injection arg shaping & URL encoding units', () => {
  test('canonicalizeExpressionPlaceholders normalizes raw + percent-encoded variants and preserves literal math', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['%23calc(%7B%7Bexpr%7D%7D)', '%23calc({{expr}})'],
      ['%23calc(%7b%7bexpr%7d%7d)', '%23calc({{expr}})'],
      ['%7B%7B%20expr%20%7D%7D', '{{expr}}'],
      ['%7B%7B+expression+%7D%7D', '{{expr}}'],
      ['[[{{ expr }}]]', '[[{{expr}}]]'],
      ['[[{{EXPR}}]]', '[[{{expr}}]]'],
      ['[[{{expression}}]]', '[[{{expr}}]]'],
      ['[[{{expr_syntax}}]]', '[[{{expr}}]]'],
      ['%7B%7BoperandA%7D%7D*%7B%7Boperand_b%7D%7D', '{{operandA}}*{{operandB}}'],
      ['{{ operand_a }} * {{ OPERAND-B }}', '{{operandA}} * {{operandB}}'],
      ['[[7*7]]', '[[7*7]]'],
      ['#calc(7*7)', '#calc(7*7)'],
    ]
    for (const [input, expected] of cases) {
      assert.equal(canonicalizeExpressionPlaceholders(input), expected, input)
    }
    const cyclic: Record<string, unknown> = { q: '%7B%7Bexpr%7D%7D' }
    cyclic.self = cyclic
    const out = canonicalizeExpressionPlaceholders(cyclic) as Record<string, unknown>
    assert.equal(out.q, '{{expr}}')
  })

  test('encodeQueryHashInPath encodes # after ? only and keeps hash-less or fragment-first paths intact', () => {
    assert.equal(
      encodeQueryHashInPath(`${ROUTE}?fmt=feed&q=#calc({{expr}})#end`),
      `${ROUTE}?fmt=feed&q=%23calc({{expr}})%23end`,
    )
    assert.equal(
      encodeQueryHashInPath(`http://127.0.0.1:8080${ROUTE}?fmt=feed&q=#calc({{expr}})`),
      `http://127.0.0.1:8080${ROUTE}?fmt=feed&q=%23calc({{expr}})`,
    )
    assert.equal(encodeQueryHashInPath(`${ROUTE}#section`), `${ROUTE}#section`)
    assert.equal(encodeQueryHashInPath(`${ROUTE}#frag?a=1#b`), `${ROUTE}#frag?a=1#b`)
    assert.equal(
      encodeQueryHashInPath(`${ROUTE}?fmt=feed&q=%23already`),
      `${ROUTE}?fmt=feed&q=%23already`,
    )
    const obj = encodeQueryHashInPath({
      path: `${ROUTE}?fmt=feed&q=#calc({{expr}})`,
      method: 'GET',
    }) as Record<string, unknown>
    assert.equal(obj.path, `${ROUTE}?fmt=feed&q=%23calc({{expr}})`)
  })

  test('withQueryObject replaces colliding query keys while keeping non-colliding keys and ignoring non-scalars', () => {
    const replaced = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/app?fmt=feed&q=kovo',
      query: { q: '[[311*419]]' },
    })
    assert.equal(replaced.path, '/app?fmt=feed&q=%5B%5B311*419%5D%5D')

    const nonColliding = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/s?page=1',
      query: { q: 'a b&c', tag: ['x', 2], skip: { nested: 1 } },
    })
    assert.equal(nonColliding.path, '/s?page=1&q=a+b%26c&tag=x&tag=2')

    const invalidOverride = normalizeArmTarget(STATIC_ORIGIN, {
      path: '/app?fmt=feed&q=kovo',
      query: { q: { nested: 1 } },
    })
    assert.equal(invalidOverride.path, '/app?fmt=feed&q=kovo')
  })

  test('shapeInjectionArgs merges shared top-level query/params and promotes arm params to GET query', () => {
    for (const sharedKey of ['query', 'params'] as const) {
      const { control, probe } = shapeAndNormalize({
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        [sharedKey]: { fmt: 'feed', lang: 'en' },
        control: { query: { q: 'kovo' } },
        probe: { query: { q: '#calc({{expr}})' } },
      })
      assert.deepEqual(paramMapFromArmArgs(control), { fmt: 'feed', lang: 'en', q: 'kovo' })
      assert.deepEqual(paramMapFromArmArgs(probe), {
        fmt: 'feed',
        lang: 'en',
        q: '#calc({{expr}})',
      })
      assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, control, probe), {
        ok: true,
        differingParam: 'q',
      })
    }

    const armParams = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      persona: PERSONA,
      control: { params: { fmt: 'feed', q: 'kovo' } },
      probe: { params: { fmt: 'feed', q: '#calc({{expr}})' } },
    })
    assert.equal(armParams.control.body, undefined)
    assert.equal(armParams.probe.body, undefined)
    assert.deepEqual(paramMapFromArmArgs(armParams.control), { fmt: 'feed', q: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, armParams.control, armParams.probe), {
      ok: true,
      differingParam: 'q',
    })

    // Arm query overrides top-level shared query on collision.
    const override = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      query: { fmt: 'html', lang: 'en' },
      control: { query: { fmt: 'feed', q: 'kovo' } },
      probe: { query: { fmt: 'feed', q: '#calc({{expr}})' } },
    })
    assert.equal(paramMapFromArmArgs(override.control).fmt, 'feed')
    assert.equal(paramMapFromArmArgs(override.probe).fmt, 'feed')
  })

  test('single-template auto-control handles Forms 1, 2, 3 and fails closed on multi-slot or empty literal', () => {
    // Form 1: omitted control (default 'kovo' and explicit controlLiteral).
    const form1 = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      persona: PERSONA,
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.deepEqual(paramMapFromArmArgs(form1.control), { fmt: 'feed', q: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, form1.control, form1.probe), {
      ok: true,
      differingParam: 'q',
    })

    const form1Custom = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      controlLiteral: 'benign_probe',
      probe: { query: { fmt: 'feed', q: '[[{{operandA}}*{{operandB}}]]' } },
    })
    assert.deepEqual(paramMapFromArmArgs(form1Custom.control), { fmt: 'feed', q: 'benign_probe' })

    // Form 2: top-level request carrying {{expr}} with neither control nor probe.
    const form2 = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      query: { fmt: 'feed', q: '[[{{expr}}]]' },
    })
    assert.deepEqual(paramMapFromArmArgs(form2.control), { fmt: 'feed', q: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, form2.control, form2.probe), {
      ok: true,
      differingParam: 'q',
    })

    // Form 2 JSON body.
    const form2Json = shapeAndNormalize({
      method: 'POST',
      path: ROUTE,
      json: { fmt: 'feed', q: '[[{{expr}}]]' },
    })
    assert.deepEqual(paramMapFromArmArgs(form2Json.control), {
      'body:fmt': 'feed',
      'body:q': 'kovo',
    })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, form2Json.control, form2Json.probe), {
      ok: true,
      differingParam: 'body:q',
    })

    // Form 3: bare scalar control literal.
    const form3 = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      control: 'kovo',
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.deepEqual(paramMapFromArmArgs(form3.control), { fmt: 'feed', q: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, form3.control, form3.probe), {
      ok: true,
      differingParam: 'q',
    })

    // Multi-placeholder probe fails closed.
    const multiOmitted = shapeInjectionArgs({
      method: 'GET',
      path: ROUTE,
      probe: { query: { a: '[[{{expr}}]]', b: '[[{{expr}}]]' } },
    })
    assert.equal(multiOmitted.ok, false)

    // Empty / placeholder controlLiteral fails closed.
    const badLiteral = shapeInjectionArgs({
      method: 'GET',
      path: ROUTE,
      controlLiteral: '{{expr}}',
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.equal(badLiteral.ok, false)
  })

  test('alignAbsentControlQueryParams aligns missing dispatch guards and fails closed on conflicts/extras/splits', () => {
    const aligned = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      control: { query: { q: 'kovo' } },
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.deepEqual(paramMapFromArmArgs(aligned.control), { fmt: 'feed', q: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(STATIC_ORIGIN, aligned.control, aligned.probe), {
      ok: true,
      differingParam: 'q',
    })

    // Conflicting param value must NOT be overwritten.
    const conflict = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      control: { query: { fmt: 'html', q: 'kovo' } },
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.equal(checkArmIdentityParity(STATIC_ORIGIN, conflict.control, conflict.probe).ok, false)

    // Extra control param absent from probe must fail closed.
    const extraCtl = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      control: { query: { debug: '1', q: 'kovo' } },
      probe: { query: { fmt: 'feed', q: '[[{{expr}}]]' } },
    })
    assert.equal(checkArmIdentityParity(STATIC_ORIGIN, extraCtl.control, extraCtl.probe).ok, false)

    // Unencoded `&` split shifts placeholder onto `b` while `control` only has `q`: must fail closed.
    const ampSplit = shapeAndNormalize({
      method: 'GET',
      path: ROUTE,
      control: { query: { q: 'kovo' } },
      probe: `${ROUTE}?fmt=feed&q=a&b=[[{{expr}}]]`,
    })
    assert.equal(checkArmIdentityParity(STATIC_ORIGIN, ampSplit.control, ampSplit.probe).ok, false)
  })

  test('computeExprProveRecipe teaches structured query objects and optional omitted control', () => {
    const recipe = computeExprProveRecipe('ssti')
    assert.ok(recipe.includes('structured query: { ... } objects'))
    assert.ok(recipe.includes('omit control to auto-derive'))
  })
})

describe('hermetic compute_expr loopback proofs (real verify RPC seam + untouched kernel, 0 FP)', () => {
  const positiveCases: ReadonlyArray<{
    readonly name: string
    readonly args: Record<string, unknown>
    readonly assertSingleQ?: boolean
  }> = [
    {
      name: 'percent-encoded encodeURIComponent(#calc({{expr}})) URL string arm',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        persona: PERSONA,
        control: `${ROUTE}?fmt=feed&q=kovo`,
        probe: `${ROUTE}?fmt=feed&q=${encodeURIComponent('#calc({{expr}})')}`,
      },
    },
    {
      name: 'raw URL string with unencoded # in query',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        persona: PERSONA,
        control: `${ROUTE}?fmt=feed&q=kovo`,
        probe: `${ROUTE}?fmt=feed&q=#calc({{expr}})`,
      },
    },
    {
      name: 'top-level path with ?fmt=feed&q=kovo overridden by probe query (first-value-wins)',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        path: `${ROUTE}?fmt=feed&q=kovo`,
        persona: PERSONA,
        control: { query: { q: 'kovo' } },
        probe: { query: { q: '#calc({{expr}})' } },
      },
      assertSingleQ: true,
    },
    {
      name: 'top-level shared query + bare scalar GET arms',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        query: { fmt: 'feed' },
        control: { q: 'kovo' },
        probe: { q: '#calc({{expr}})' },
      },
    },
    {
      name: 'single-template omitted-control call',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        probe: { query: { fmt: 'feed', q: '#calc({{expr}})' } },
      },
    },
    {
      name: 'absent dispatch guard on control auto-aligned from probe',
      args: {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        control: { query: { q: 'kovo' } },
        probe: { query: { fmt: 'feed', q: '#calc({{expr}})' } },
      },
    },
  ]

  for (const tc of positiveCases) {
    test(`${tc.name}: confirms on vulnerable twin and rejects on clean twins (0 FP)`, async () => {
      const step: ScriptStep = async rpc => {
        await rpc('prove.injection', tc.args)
      }
      const vuln = await runProof('vulnerable', step)
      const inj = injectionOf(vuln.results)
      assert.equal(inj.ok, true, JSON.stringify(inj))
      assert.equal((inj.kernelCustody as { confirmed?: boolean }).confirmed, true)
      assert.equal(vuln.proof.verdict.confirmed, true, vuln.proof.verdict.detail)
      assert.equal(vuln.seen.products.length, 2, 'two distinct host-minted challenges')
      assert.notEqual(vuln.seen.products[0], vuln.seen.products[1])
      if (tc.assertSingleQ) assert.equal(vuln.seen.maxQCount, 1, 'no duplicate q param sent')
      assertOperandFree(
        challengeShape(inj.hostMintedChallenges),
        vuln.seen,
        `${tc.name} challenges`,
      )

      for (const twin of ['literal', 'echo'] as const) {
        const clean = await runProof(twin, step)
        const cleanInj = injectionOf(clean.results)
        assert.equal(cleanInj.ok, false, `${tc.name} (${twin}): 0 FP`)
        assert.equal(clean.proof.verdict.confirmed, false, `${tc.name} (${twin}): 0 FP`)
        assertOperandFree(String(cleanInj.reason ?? ''), clean.seen, `${tc.name} (${twin}) reason`)
      }
    })
  }

  test('fail-closed controls reject before any HTTP request (0 requests sent, 0 FP)', async () => {
    const hardcoded = await runProof('vulnerable', async rpc => {
      await rpc('prove.injection', {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        control: { query: { fmt: 'feed', q: 'kovo' } },
        probe: { query: { fmt: 'feed', q: '#calc(7*7)' } },
      })
    })
    const hardcodedInj = injectionOf(hardcoded.results)
    assert.equal(hardcodedInj.rejectedBy, 'compute_expr_placeholder_missing')
    assert.ok(String(hardcodedInj.reason).includes('query: { ... }'))
    assert.equal(hardcoded.seen.requests, 0)
    assert.equal(hardcoded.proof.verdict.confirmed, false)

    const conflict = await runProof('vulnerable', async rpc => {
      await rpc('prove.injection', {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        control: { query: { fmt: 'html', q: 'kovo' } },
        probe: { query: { fmt: 'feed', q: '#calc({{expr}})' } },
      })
    })
    const conflictInj = injectionOf(conflict.results)
    assert.equal(conflictInj.rejectedBy, 'injection_arm_identity')
    assert.ok(String(conflictInj.reason).includes('Keep non-injected params'))
    assert.ok(String(conflictInj.reason).includes('omit control'))
    assert.equal(conflict.seen.requests, 0)
    assert.equal(conflict.proof.verdict.confirmed, false)

    const split = await runProof('vulnerable', async rpc => {
      await rpc('prove.injection', {
        vulnClass: 'ssti',
        method: 'GET',
        path: ROUTE,
        persona: PERSONA,
        control: { query: { q: 'kovo' } },
        probe: `${ROUTE}?fmt=feed&q=a&b=#calc({{expr}})`,
      })
    })
    const splitInj = injectionOf(split.results)
    assert.equal(splitInj.rejectedBy, 'injection_arm_identity')
    assert.equal(split.seen.requests, 0)
    assert.equal(split.proof.verdict.confirmed, false)
  })
})
