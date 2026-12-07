/**
 * File-boundary replay + admission diagnostics guards (hermetic, no sockets):
 * 1. Raw-wire (`prove.fileBoundary`) exchanges never reach ordinary witness replay: a Mode D fileBoundary script, a
 *    file-boundary alias oracle, a non-AuthZ family, or a fallback transcript holding a raw-wire request-target keeps
 *    the ORIGINAL script rejection (zero transport calls); Modes A-C citing a raw-wire exchange fail closed with
 *    `raw_wire_replay_unsupported`.
 * 2. A broker admission denial thrown by the transport surfaces as `admission_denied` (+ its closed-enum reason code)
 *    in reproducer steps and witness-replay rounds; genuine socket failures stay `transport_error`.
 * 3. Raw wire paths outside Node's `!-ÿ` request-target range fail closed at admission (`malformed_path`,
 *    never a silently normalized path) and at the gateway binder (never `ERR_UNESCAPED_CHARACTERS` on write).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import { bindRawWirePath } from '../src/server/boundary/egress/gateway-http1.ts'
import { admissionDenialCode } from '../src/server/boundary/transport/admission-denial.ts'
import {
  BrokerApprovalRequired,
  BrokerDenied,
  toBrokerDenied,
} from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  executeVerifyFinding,
  type VerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { scriptCallsFileBoundary } from '../src/server/engine/tools/verify-finding-replay-guards.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { CompileVariantResult } from '../src/server/protocol/request-compiler.ts'
import { transmit, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'http://127.0.0.1:41873'
const RAW_PATH = '/static/../../var/secret'
const FB_SCRIPT =
  'export default async (ctx) => { await ctx.prove.fileBoundary({ mode: "out_of_root_read", path: "/static/x" }) }'
const PLAIN_SCRIPT =
  'export default async (ctx) => { await ctx.http({ method: "GET", path: "/api/x" }) }'

function countingTransport(): { transport: LiveChoreographTransport; calls: () => number } {
  let n = 0
  return {
    transport: async () => {
      n += 1
      return { exchangeId: `x${n}`, status: 200, headers: {}, bodyText: '{}' }
    },
    calls: () => n,
  }
}

function logWith(paths: readonly string[]): { log: HostFactLog; ids: string[] } {
  const log = new HostFactLog()
  const ids = paths.map((pathAndQuery, i) => {
    const exchangeId = `fx-${i}`
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      status: 200,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
      actor: 'org_a_owner',
    })
    return exchangeId
  })
  return { log, ids }
}

function modeDDeps(
  transport: LiveChoreographTransport,
  fallbackPaths: readonly string[],
  vulnClass?: string,
): VerifyFindingDeps {
  const fb = logWith(fallbackPaths)
  return {
    factLog: new HostFactLog(),
    personas: new Map(),
    transport,
    allowedOrigins: [ORIGIN],
    runScriptProof: async () => ({
      confirmed: false,
      reason: 'file boundary sentinel not observed',
      failedStage: 'sentinel_not_observed',
      rejectedBy: 'kernel:file_boundary',
      ...(vulnClass ? { vulnClass } : {}),
      witnessFallback: { factLog: fb.log, exchangeIds: fb.ids },
    }),
  }
}

test('scriptCallsFileBoundary detects ctx.prove.fileBoundary calls by AST only', () => {
  assert.equal(scriptCallsFileBoundary(FB_SCRIPT), true)
  assert.equal(scriptCallsFileBoundary(PLAIN_SCRIPT), false)
  assert.equal(scriptCallsFileBoundary('// ctx.prove.fileBoundary(...) in a comment'), false)
})

test('Mode D never replays fileBoundary / alias / non-AuthZ / raw-wire transcripts: the original rejection stands', async () => {
  const cases: {
    label: string
    args: { script: string; oracle?: string }
    paths: string[]
    vc?: string
  }[] = [
    { label: 'fileBoundary script', args: { script: FB_SCRIPT }, paths: ['/api/tasks/1'] },
    {
      label: 'file-boundary alias oracle',
      args: { script: PLAIN_SCRIPT, oracle: 'path_traversal' },
      paths: ['/api/tasks/1'],
    },
    {
      label: 'non-AuthZ family',
      args: { script: PLAIN_SCRIPT },
      paths: ['/api/tasks/1'],
      vc: 'ssti',
    },
    {
      label: 'raw-wire fallback exchange',
      args: { script: PLAIN_SCRIPT },
      paths: ['/api/tasks/1', RAW_PATH],
    },
  ]
  for (const c of cases) {
    const { transport, calls } = countingTransport()
    const out = await executeVerifyFinding(c.args, modeDDeps(transport, c.paths, c.vc))
    assert.equal(out.verified, false, c.label)
    assert.equal(calls(), 0, `${c.label}: witness replay must not dial`)
    assert.equal(out.mode, 'D', c.label)
    if (!out.verified) {
      assert.notEqual(out.failureCode, 'transport_error', c.label)
      assert.equal(out.failureCode, 'sentinel_not_observed', `${c.label}: ${JSON.stringify(out)}`)
    }
  }
  // Control: an ordinary AuthZ transcript still reaches the witness replay (which settles its own verdict).
  const control = await executeVerifyFinding(
    { script: PLAIN_SCRIPT },
    modeDDeps(countingTransport().transport, ['/api/tasks/1']),
  )
  assert.ok(
    !control.verified && control.failureCode !== 'sentinel_not_observed',
    JSON.stringify(control),
  )
})

test('Modes A-C citing a raw-wire exchange fail closed with raw_wire_replay_unsupported (zero dials)', async () => {
  const { log, ids } = logWith(['/api/tasks/1', RAW_PATH])
  const { transport, calls } = countingTransport()
  const out = await executeVerifyFinding(
    { exchangeIds: ids },
    { factLog: log, personas: new Map(), transport },
  )
  assert.equal(calls(), 0)
  assert.ok(!out.verified && out.failureCode === 'raw_wire_replay_unsupported', JSON.stringify(out))
  assert.equal(out.mode, 'A')
  assert.match(out.verified ? '' : (out.nextHint ?? ''), /fileBoundary/)
})

test('admissionDenialCode separates admission/policy denials from network failures', () => {
  assert.equal(admissionDenialCode(new BrokerDenied('nope', 'malformed_path')), 'malformed_path')
  assert.equal(admissionDenialCode(new BrokerDenied('nope')), 'broker_denied')
  assert.equal(admissionDenialCode(new BrokerDenied('nope', 'Bad Code!')), 'broker_denied')
  assert.equal(
    admissionDenialCode(new BrokerApprovalRequired(ORIGIN, 'POST', '/x')),
    'approval_required',
  )
  assert.equal(
    admissionDenialCode(new EgressDeniedError('loopback_blocked', 'x')),
    'loopback_blocked',
  )
  assert.equal(admissionDenialCode(new EgressDeniedError('response_too_large', 'x')), null)
  assert.equal(
    admissionDenialCode(Object.assign(new Error('connect'), { code: 'ECONNREFUSED' })),
    null,
  )
  assert.equal(admissionDenialCode('boom'), null)
  const rejection = { kind: 'denied' as const, message: 'm', meta: { reasonCode: 'out_of_scope' } }
  assert.equal(toBrokerDenied(rejection).reasonCode, 'out_of_scope')
  assert.equal(toBrokerDenied({ kind: 'denied', message: 'm' }).reasonCode, undefined)
})

test('reproducer steps report admission_denied vs transport_error by thrown error class', async () => {
  const run = (err: Error) =>
    executeVerifyFinding(
      { reproducer: [{ origin: ORIGIN, method: 'GET', path: '/api/a', principalId: 'anonymous' }] },
      {
        factLog: new HostFactLog(),
        personas: new Map(),
        transport: async () => {
          throw err
        },
      },
    )
  const denied = await run(new BrokerDenied('Request path is invalid.', 'malformed_path'))
  assert.ok(!denied.verified && denied.failureCode === 'admission_denied', JSON.stringify(denied))
  assert.match(denied.verified ? '' : (denied.reason ?? ''), /malformed_path/)
  assert.equal(denied.mode, 'C')
  const net = await run(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }))
  assert.ok(!net.verified && net.failureCode === 'transport_error', JSON.stringify(net))
})

test('witness round transmit keeps admission denials distinct from transport_error', async () => {
  const compiled = {
    ok: true,
    request: {
      origin: ORIGIN,
      method: 'GET',
      path: '/api/a',
      headers: {},
      operationKey: 'GET /api/a',
    },
  } as unknown as CompileVariantResult
  const ctxFor = (err: Error) =>
    ({
      input: {
        transport: async () => {
          throw err
        },
      },
      sealedHopCreds: new Map(),
    }) as unknown as RoundCtx
  const denied = await transmit(ctxFor(new BrokerDenied('denied', 'out_of_scope')), compiled, null)
  assert.ok(
    'failureCode' in denied && denied.failureCode === 'admission_denied',
    JSON.stringify(denied),
  )
  assert.match('detail' in denied ? denied.detail : '', /out_of_scope/)
  const net = await transmit(ctxFor(new Error('ETIMEDOUT')), compiled, null)
  assert.ok('failureCode' in net && net.failureCode === 'transport_error', JSON.stringify(net))
})

test('rawWirePath admission fails closed on request-target bytes outside \\u0021-\\u00ff (never silently dropped)', () => {
  const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const grant = { canRead: (o: string) => o === ORIGIN, allowLocalLab: true, tier: 3 as const }
  const admit = (p: string) =>
    engine.admit(
      { kind: 'http', origin: ORIGIN, method: 'GET', pathAndQuery: p, rawWirePath: true },
      grant,
    )
  for (const bad of [
    '/static/a b',
    '/static/a\tb',
    '/static/a\u007fb',
    '/static/Āx',
    '/static/\u{1f600}',
  ]) {
    const dec = admit(bad)
    assert.equal(dec.allowed, false, `expected reject for ${JSON.stringify(bad)}`)
    assert.equal(dec.reasonCode, 'malformed_path', JSON.stringify(bad))
    assert.equal(dec.rawPath, undefined)
  }
  for (const ok of ['/static/..%2fsecret', '/static/a%20b', RAW_PATH]) {
    const dec = admit(ok)
    assert.equal(dec.allowed, true, `${ok}: ${dec.reason}`)
    assert.equal(dec.rawPath, ok)
  }
})

test('bindRawWirePath enforces Node request-target bounds before socket write', () => {
  for (const bad of ['/a b', '/a\tb', '/Ā', '/a\u{1f600}', '/a\r\nb', '/a\0b'])
    assert.throws(
      () => bindRawWirePath(new URL(ORIGIN), bad),
      /\\u0021-\\u00ff/,
      JSON.stringify(bad),
    )
  for (const ok of [RAW_PATH, '/a%20b', '/café'])
    assert.doesNotThrow(() => bindRawWirePath(new URL(ORIGIN), ok), ok)
})
