/**
 * Non-AuthZ `ctx.prove.*` parity + trace host-custody extraction.
 *
 * 1. Every `ctx.prove.<method>` named by the trace `verify_finding` hints and the Mode D guide is a callable member of
 *    the staged SDK's `ctx.prove` (`kovo_verify.ts`) and is declared by the shim's SDK tables, and each non-AuthZ
 *    method forwards to its existing host proof op.
 * 2. `buildNonAuthzCustodyFromFactLog` carries real host-minted `compute_expr` / `timing_dose` custody into the kernel
 *    and fails closed (typed preflight, `0` FP) on forged, transplanted, or absent custody; `browser_exec` has no host
 *    recorder and always fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  defaultHostMintedOracle,
  exactPathnameOf,
  type HostMintedExpressionChallenge,
  type HostMintedTimingChallenge,
} from '../src/server/proof-receipt.ts'
import { NonAuthzHostCustodyMissingError } from '../src/server/verify/compiler/non-authz-host-custody.ts'
import {
  buildNonAuthzCustodyFromFactLog,
  NON_AUTHZ_ORACLE_IDS,
  verifyNonAuthzFinding,
  type NonAuthzOracleId,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  NON_AUTHZ_PROVE_SDK_METHODS,
  UNIVERSAL_PROVE_SDK_METHODS,
  VERIFY_FINDING_MODE_D_PROVE_GUIDE,
  withReproducerPrimitives,
} from '../src/server/verify/script/plain-reproducer-shim.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { createReproducerContext } from '../worker/kovo_verify/reproducer.ts'

const ORIGIN = 'http://127.0.0.1:4010'
const ROUTE = '/render'
const PROVE_REF_RE = /ctx\.prove\.([A-Za-z_]\w*)/g

type Call = { op: string; args: Record<string, unknown> }
/** A staged-SDK context whose brokered RPC is a recorder (no socket, no container). */
function stubContext(): { ctx: VerifyContext; calls: Call[] } {
  const calls: Call[] = []
  const ctx = Object.create(VerifyContext.prototype) as VerifyContext
  Object.assign(ctx, {
    callRpc: async (op: string, args: Record<string, unknown>) => {
      calls.push({ op, args })
      return { ok: false, confirmed: false }
    },
    recordProofClaims: () => {},
  })
  return { ctx, calls }
}

const proveRefs = (text: string): string[] => [...text.matchAll(PROVE_REF_RE)].map(m => m[1]!)

let seqCounter = 0
function record(
  log: HostFactLog,
  f: {
    id: string
    query: string
    body: string
    status?: number
    durationMs?: number
    expr?: HostMintedExpressionChallenge
    timing?: HostMintedTimingChallenge
  },
): Readonly<HostExchangeFact> {
  return log.recordExchange({
    seq: ++seqCounter,
    exchangeId: f.id,
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: `${ROUTE}?${f.query}`,
    status: f.status ?? 200,
    rawResponseBody: f.body,
    ...(f.durationMs !== undefined ? { durationMs: f.durationMs } : {}),
    ...(f.expr ? { hostExpressionChallenge: f.expr } : {}),
    ...(f.timing ? { hostTimingChallenge: f.timing } : {}),
  })
}

/** Mint + bind one expression challenge exactly like `prove.injection` (target tuple, then exchange). */
function mintExpr(runId: string, exchangeId: string): HostMintedExpressionChallenge {
  const ch = defaultHostMintedOracle.mintExpressionChallenge('ssti', '*', { runId, origin: ORIGIN })
  const target = { origin: ORIGIN, method: 'GET', route: ROUTE, param: 'name', armRole: 'probe' }
  const bound = defaultHostMintedOracle.bindExpressionChallenge(ch, target, `${exchangeId}_t`)
  return defaultHostMintedOracle.bindExpressionChallenge(
    bound,
    { ...target, exchangeId },
    exchangeId,
  )
}

function computeTrace(opts: { runId: string; evaluate: boolean; mintRunId?: string }) {
  const log = new HostFactLog({ runId: opts.runId })
  const mintRun = opts.mintRunId ?? opts.runId
  const ctrl = record(log, { id: 'ce-ctrl', query: 'name=alice', body: 'Hello alice' })
  const facts = [ctrl]
  for (const id of ['ce-a', 'ce-b']) {
    const ch = mintExpr(mintRun, id)
    const query = `name=${encodeURIComponent(`{{${ch.expressionSyntax}}}`)}`
    facts.push(
      record(log, {
        id,
        query,
        body: `Hello ${opts.evaluate ? ch.expectedOutput : 'x'}`,
        expr: ch,
      }),
    )
  }
  return { log, facts }
}

describe('ctx.prove non-AuthZ parity', () => {
  test('every ctx.prove method in the trace hints and the Mode D guide exists on the staged SDK and the shim tables', async () => {
    const hints: string[] = []
    for (const oracle of NON_AUTHZ_ORACLE_IDS) {
      const v = await verifyNonAuthzFinding({
        oracle: oracle as NonAuthzOracleId,
        factLog: new HostFactLog({ runId: 'run-parity' }),
        exchangeIds: [],
        runId: 'run-parity',
      })
      assert.equal(v.verified, false, `${oracle}: an empty trace never confirms`)
      if (!v.verified) hints.push(v.nextHint)
    }
    // Kernel-reached hints (custody present but the kernel rejects) for the host-custody families.
    const rejected = computeTrace({ runId: 'run-parity-hint', evaluate: false })
    const ce = await verifyNonAuthzFinding({
      oracle: 'ssti',
      factLog: rejected.log,
      exchangeIds: rejected.facts.map(f => f.exchangeId),
      runId: 'run-parity-hint',
    })
    assert.equal(ce.verified, false)
    if (!ce.verified) hints.push(ce.nextHint)
    const referenced = new Set([
      ...proveRefs(hints.join('\n')),
      ...proveRefs(VERIFY_FINDING_MODE_D_PROVE_GUIDE),
    ])
    for (const m of ['booleanDiff', 'injection', 'timingDiff'])
      assert.ok(referenced.has(m), `hints teach ctx.prove.${m}`)
    const declared = new Set<string>([
      ...UNIVERSAL_PROVE_SDK_METHODS,
      ...NON_AUTHZ_PROVE_SDK_METHODS,
    ])
    const { ctx } = stubContext()
    for (const m of referenced) {
      assert.ok(declared.has(m), `ctx.prove.${m} is declared by plain-reproducer-shim SDK tables`)
      assert.equal(
        typeof (ctx.prove as Record<string, unknown>)[m],
        'function',
        `staged SDK ctx.prove.${m} is callable`,
      )
    }
    for (const m of NON_AUTHZ_PROVE_SDK_METHODS) {
      assert.ok(
        VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes(`ctx.prove.${m}(`),
        `Mode D guide teaches ctx.prove.${m}`,
      )
    }
    assert.equal(
      VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').length,
      6,
      'the guide stays a 6-line rule',
    )
    // The oob entry teaches both host-served inject shapes (callback canary fields + object form placeholders).
    for (const token of [
      'c.url',
      'inject: {target, method, body:',
      '{{canaryUrl}}',
      '{{canaryHost}}',
    ])
      assert.ok(
        VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes(token),
        `Mode D oob guide documents ${token}`,
      )
    const bridged = withReproducerPrimitives(
      'export default async function (ctx) { return ctx.summary({ title: "t" }) }',
    )
    assert.ok(!bridged.includes('prove.'), 'the shim never re-implements ctx.prove.*')
  })

  test('non-AuthZ ctx.prove methods route through the existing host proof ops (one path, forced mode)', async () => {
    const { ctx, calls } = stubContext()
    await ctx.prove.booleanDiff({ control: '/a', variant: '/b', mode: 'timing' })
    await ctx.prove.timingDiff({ control: '/a', variant: '/b' })
    await ctx.prove.injection({ control: '/a', probe: '/b' })
    await ctx.prove.oob({ target: '/a' })
    assert.deepEqual(
      calls.map(c => [c.op, c.args.mode ?? null]),
      [
        ['prove.differential', 'boolean'],
        ['prove.differential', 'timing'],
        ['prove.injection', null],
        ['prove.oob', null],
      ],
    )
    await assert.rejects(() => ctx.prove.injection(null as never), /requires an argument object/)
  })

  test('plain reproducer runtime exposes the same ctx.prove surface and op routing as the staged SDK (mode parity)', async () => {
    const plainCalls: Call[] = []
    const { ctx: plain } = createReproducerContext({
      context: { runId: 'run-parity', targetOrigins: [ORIGIN] },
      rpc: async (op, args) => {
        plainCalls.push({ op, args })
        return { ok: false, confirmed: false }
      },
    })
    const { ctx: staged, calls: stagedCalls } = stubContext()
    assert.deepEqual(Object.keys(plain.prove).sort(), Object.keys(staged.prove).sort())
    for (const m of NON_AUTHZ_PROVE_SDK_METHODS)
      assert.equal(typeof plain.prove[m], 'function', `plain ctx.prove.${m}`)
    for (const c of [plain, staged]) {
      await c.prove.booleanDiff({ control: '/a', variant: '/b', mode: 'timing' })
      await c.prove.timingDiff({ control: '/a', variant: '/b' })
      await c.prove.injection({ control: '/a', probe: '/b' })
      await c.prove.oob({ target: '/a' })
    }
    const shape = (calls: Call[]) => calls.map(c => [c.op, c.args.mode ?? null])
    assert.deepEqual(shape(plainCalls), shape(stagedCalls))
    await assert.rejects(() => plain.prove.oob([] as never), /requires an argument object/)
  })
})

describe('trace host-custody extraction', () => {
  test('compute_expr: real host-minted challenges reach the kernel and confirm', async () => {
    const { log, facts } = computeTrace({ runId: 'run-ce-tp', evaluate: true })
    const req = buildNonAuthzCustodyFromFactLog('ssti', facts, 'run-ce-tp')
    assert.equal(req.family, 'compute_expr')
    if (req.family !== 'compute_expr') return
    assert.equal(req.input.benignControl.literal, 'alice')
    assert.ok(
      req.input.challengeA.expected.length >= 5 && req.input.challengeA.factors.every(Boolean),
    )
    assert.equal(dispatchNonAuthzCustody(req).confirmed, true)
    const v = await verifyNonAuthzFinding({
      oracle: 'ssti',
      factLog: log,
      exchangeIds: facts.map(f => f.exchangeId),
      runId: 'run-ce-tp',
    })
    assert.equal(v.verified, true, JSON.stringify(v))
  })

  test('compute_expr: unevaluated responses are kernel-rejected (clean twin)', () => {
    const { facts } = computeTrace({ runId: 'run-ce-clean', evaluate: false })
    const out = dispatchNonAuthzCustody(
      buildNonAuthzCustodyFromFactLog('ssti', facts, 'run-ce-clean'),
    )
    assert.equal(out.confirmed, false)
  })

  test('compute_expr: forged, foreign-run, transplanted or absent challenges fail closed before the kernel', async () => {
    const foreign = computeTrace({
      runId: 'run-ce-victim',
      evaluate: true,
      mintRunId: 'run-ce-other',
    })
    assert.throws(
      () => buildNonAuthzCustodyFromFactLog('ssti', foreign.facts, 'run-ce-victim'),
      (e: unknown) =>
        e instanceof NonAuthzHostCustodyMissingError &&
        e.failureCode === 'compute_expr_host_custody_missing',
    )
    const real = computeTrace({ runId: 'run-ce-forge', evaluate: true })
    const [ctrl, a, b] = real.facts as [HostExchangeFact, HostExchangeFact, HostExchangeFact]
    const forged = {
      ...a.hostExpressionChallenge!,
      operandA: a.hostExpressionChallenge!.operandA + 1,
    }
    assert.throws(() =>
      buildNonAuthzCustodyFromFactLog(
        'ssti',
        [ctrl, { ...a, hostExpressionChallenge: forged }, b],
        'run-ce-forge',
      ),
    )
    const swapped = [
      ctrl,
      { ...a, hostExpressionChallenge: b.hostExpressionChallenge },
      { ...b, hostExpressionChallenge: a.hostExpressionChallenge },
    ]
    assert.throws(
      () => buildNonAuthzCustodyFromFactLog('ssti', swapped, 'run-ce-forge'),
      'transplanted stamps never verify',
    )
    const plain = new HostFactLog({ runId: 'run-ce-none' })
    const ids = ['n0', 'n1', 'n2'].map(
      id => record(plain, { id, query: `name=${id}`, body: 'ok' }).exchangeId,
    )
    const v = await verifyNonAuthzFinding({
      oracle: 'cmdi',
      factLog: plain,
      exchangeIds: ids,
      runId: 'run-ce-none',
    })
    assert.equal(v.verified, false)
    if (!v.verified) {
      assert.equal(v.failureCode, 'compute_expr_host_custody_missing')
      assert.equal(v.rejectedBy, 'verify_finding_custody')
      assert.match(v.nextHint, /ctx\.prove\.injection/)
    }
  })

  test('timing_dose: host-minted dose stamps become interleaved kernel trials; unstamped arms fail closed', async () => {
    const runId = 'run-td'
    const log = new HostFactLog({ runId })
    const challenges = new Map<number, HostMintedTimingChallenge>(
      [1000, 2000].map(ms => [
        ms,
        defaultHostMintedOracle.mintTimingChallenge('sqli', ms, undefined, {
          runId,
          origin: ORIGIN,
        }),
      ]),
    )
    const order = [0, 1, 2, 2, 0, 1, 0, 2, 1, 1, 0, 2, 2, 1, 0, 0, 2, 1, 1, 2, 0, 2, 0, 1]
    const ids: string[] = []
    order.forEach((dose, i) => {
      const id = `td-${i}`
      const base = challenges.get(dose === 0 ? 1000 : dose * 1000)!
      const stamp = defaultHostMintedOracle.stampTimingChallengeArm(
        base,
        dose === 0 ? 'control' : 'probe',
        {
          origin: ORIGIN,
          method: 'GET',
          route: exactPathnameOf(`${ROUTE}?q=${i}`),
          exchangeId: id,
        },
      )
      ids.push(
        record(log, {
          id,
          query: `q=${i}`,
          body: 'ok',
          durationMs: 40 + dose * 1000 + ((i * 7) % 11),
          timing: stamp,
        }).exchangeId,
      )
    })
    const req = buildNonAuthzCustodyFromFactLog('blind_time_sqli', log.orderedExchanges(ids), runId)
    assert.equal(req.family, 'timing_dose')
    if (req.family !== 'timing_dose') return
    assert.deepEqual([...new Set(req.input.trials.map(t => t.doseSeconds))].sort(), [0, 1, 2])
    assert.equal(req.input.mechanism, 'mysql_sleep')
    const v = await verifyNonAuthzFinding({
      oracle: 'blind_time_sqli',
      factLog: log,
      exchangeIds: ids,
      runId,
    })
    assert.equal(v.verified, true, JSON.stringify(v))
    const foreign = await verifyNonAuthzFinding({
      oracle: 'blind_time_sqli',
      factLog: log,
      exchangeIds: ids,
      runId: 'run-td-other',
    })
    assert.equal(foreign.verified, false, 'stamps minted for another run never verify')
    if (!foreign.verified) assert.equal(foreign.failureCode, 'timing_dose_host_custody_missing')
  })

  test('browser_exec: no host sink-binding recorder => typed fail-closed preflight (never synthesized custody)', async () => {
    const log = new HostFactLog({ runId: 'run-xss' })
    const id = record(log, { id: 'x1', query: 'q=1', body: '<html></html>' }).exchangeId
    for (const oracle of ['xss_stored', 'xss_reflected', 'xss_dom'] as const) {
      const v = await verifyNonAuthzFinding({
        oracle,
        factLog: log,
        exchangeIds: [id],
        runId: 'run-xss',
      })
      assert.equal(v.verified, false)
      if (!v.verified) assert.equal(v.failureCode, 'browser_exec_host_custody_missing')
    }
  })
})
