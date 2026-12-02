/**
 * CA-W2-A — fast hermetic guards for generic, non-kernel compiler seams:
 *   1. (Audit #10 D1) the trace compiler's synthesized ANON control never attaches a session jar, so a compiled 1-hop
 *      anon synthetic-sentinel differential is executed end-to-end (real loopback app + RequestBroker + VerifyRpcServer
 *      + real composite verification) and CONFIRMS; persona controls keep their isolated session.
 *   2. (Audit #10 D2b) a redaction placeholder in a compiled request path/query/header fails closed (never sent literally).
 *   3. (Audit #6 D21) framework routing headers (Server Action selector) are never sealed as a capability.
 *   4. (Audit #8 D7) a control placed after a read-only dynamic hop on a unique-field create gets its own fresh nonce.
 *   5. (Audit #8 D1/D3) 2-persona owner→attacker IDOR drafts keep the owner's create hop; an anon denied control is
 *      accepted for a named-persona terminal.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/v9/broker-policy.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/v9/causal-autocompiler.ts'
import { createLocalAttemptFactory } from '../src/server/verify/rpc/verify-rpc.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_DIR = join(REPO_ROOT, 'worker', 'kovo_verify')
const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

async function startApp(t: TestContext, handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ origin: string; port: number }> {
  const srv = createServer(handler)
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  const port = (srv.address() as { port: number }).port
  t.after(() => new Promise<void>(r => { srv.closeAllConnections(); srv.close(() => r()) }))
  return { origin: `http://127.0.0.1:${port}`, port }
}

async function runCompiled(script: string, origin: string, port: number, personas: Map<string, ResolvedPersona> = new Map(), attackerPersonas: string[] = []) {
  const grant: Grant = {
    origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200, personas,
    canRead: c => c === origin, isStateChangeApproved: () => true, audit: () => {},
  }
  const openAttempt = createLocalAttemptFactory({
    sdkDir: SDK_DIR,
    timeoutMs: 15_000,
    createRpcOptions: (_nonce, attempt) => ({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant,
      runId: `ca-w2-${attempt}-${randomUUID().slice(0, 6)}`,
      assignmentId: 'assign-ca-w2',
      targetOrigins: [origin],
      ...(attackerPersonas.length ? { compositeVerifyOptions: { attackerPersonas } } : {}),
    }),
  })
  return verifyScript({
    candidate: { name: 'ca-w2-compiled.ts', runtime: 'ts', title: 'compiled trace replay', code: script },
    openAttempt,
    fastFailOnAttempt1: true,
    timeoutMs: 20_000,
  })
}

describe('CA-W2 D1: anon synthetic-sentinel differential confirms end-to-end', () => {
  test('compiled 1-hop anon sentinel trace runs against loopback app + broker + kernel and confirms', async (t) => {
    const seenAuth: Array<string | undefined> = []
    const { origin, port } = await startApp(t, (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (u.pathname === '/api/reports/summary') {
        const auth = req.headers.authorization
        seenAuth.push(auth)
        // Header-presence-only guard: any Authorization header passes (the defect under test).
        const ok = typeof auth === 'string' && auth.length > 0
        const body = JSON.stringify(ok ? { reports: [{ id: 'rpt_1001', total: 42 }] } : { error: 'unauthorized' })
        res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
        res.end(body)
        return
      }
      res.writeHead(404).end('not found')
    })
    const ex: RecordedRequestExchange = {
      exchangeId: 'ex_variant', origin, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
      requestHeaders: { Authorization: SENTINEL }, responseBody: '{"reports":[{"id":"rpt_1001","total":42}]}',
    }
    const res = compileTraceToKovoVerifyScript({
      submission: { title: 'header presence guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId },
      exchanges: [ex], allowedPersonas: ['alice'], runOrigin: origin,
    })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    assert.equal(/session:/.test(res.script ?? ''), false, res.script ?? '')
    const verdict = await runCompiled(res.script!, origin, port)
    const detail = `${verdict.detail} ${verdict.stderrPreview ?? ''} ${verdict.attempts.flatMap(a => a.failures).join(' ')}`
    assert.equal(verdict.confirmed, true, detail)
    assert.ok(seenAuth.includes(SENTINEL), 'variant arm sent the sentinel')
    assert.ok(seenAuth.includes(undefined), 'control arm sent no Authorization')
  })
})

describe('CA-W2 D1: anon control is unbound; persona control keeps its isolated jar', () => {
  const ORIGIN = 'https://app.example.test'
  const variant = (persona?: string, headers: Record<string, string> = { Authorization: SENTINEL }): RecordedRequestExchange => ({
    exchangeId: 'ex_t', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
    requestHeaders: headers, ...(persona ? { persona } : {}),
  })
  const ctrlLine = (ex: RecordedRequestExchange, allowed?: string[]) => {
    const res = compileTraceToKovoVerifyScript({ submission: { title: 'guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId }, exchanges: [ex], ...(allowed ? { allowedPersonas: allowed } : {}), runOrigin: ORIGIN })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    return res.script!.split('\n').find(l => /\bctrl =/.test(l))!
  }

  test('anon control: ctx.http_send control arm, no session, no `as:`, registered by reference', () => {
    for (const persona of [undefined, 'anon']) {
      const line = ctrlLine(variant(persona))
      assert.match(line, /const ctrl = await ctx\.http_send\(/, line)
      assert.match(line, /arm: "control", role: "control"/, line)
      assert.match(line, /; ch\.control\(ctrl\)$/, line)
      assert.equal(/session:|as:|authorization/i.test(line), false, line)
    }
  })

  test('persona control still uses ch.control with the persona and the isolated ctrl_clean jar', () => {
    const line = ctrlLine(variant('alice', {}), ['alice'])
    assert.match(line, /await ch\.control\(/, line)
    assert.match(line, /as: "alice"/, line)
    assert.match(line, /session: "ctrl_clean"/, line)
  })

  test('FP guard: a public endpoint (control also 200) never confirms through the unbound anon control', async (t) => {
    const { origin, port } = await startApp(t, (req, res) => {
      const body = JSON.stringify({ status: 'public' })
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
      res.end(body)
    })
    const ex: RecordedRequestExchange = { ...variant(), origin, responseBody: '{"status":"public"}' }
    const res = compileTraceToKovoVerifyScript({ submission: { title: 'public route', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId }, exchanges: [ex], runOrigin: origin })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    const verdict = await runCompiled(res.script!, origin, port)
    assert.equal(verdict.confirmed, false, verdict.detail)
  })
})

describe('CA-W2 D2b: redaction placeholders fail closed', () => {
  const ORIGIN = 'https://app.example.test'
  const compileOne = (ex: RecordedRequestExchange) => compileTraceToKovoVerifyScript({
    submission: { title: 'redacted', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId, attackerPersona: 'alice' },
    exchanges: [ex], allowedPersonas: ['alice'], runOrigin: ORIGIN,
  })
  const base = (over: Partial<RecordedRequestExchange>): RecordedRequestExchange => ({ exchangeId: 'ex_r', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items/itm_1001/share', status: 200, persona: 'alice', timestampMs: 1, ...over })

  test('literal and URL-encoded placeholders in path/query or headers are uncompilable', () => {
    const cases: Array<Partial<RecordedRequestExchange>> = [
      { pathAndQuery: '/api/items/itm_1001/share?[redacted]' },
      { pathAndQuery: '/api/items/itm_1001/share?%5Bredacted%5D=' },
      { pathAndQuery: '/api/items/itm_1001/share?%5bREDACTED%5d=' },
      { requestHeaders: { 'X-Csrf-Token': '[redacted]' } },
      { requestHeaders: { 'X-Request-Ref': '[redacted:handle_1]' } },
    ]
    for (const over of cases) {
      const res = compileOne(base(over))
      assert.equal(res.ok, false, JSON.stringify(over))
      assert.equal(res.script, undefined)
      assert.ok(res.uncompilableReasons.some(r => r.startsWith('redacted_placeholder_in_request')), res.uncompilableReasons.join('; '))
    }
  })

  test('clean requests and stripped credential headers carrying a placeholder still compile', () => {
    const res = compileOne(base({ requestHeaders: { Authorization: '[redacted]', Cookie: '[redacted]', 'X-Request-Ref': 'ref-ok-1' } }))
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    assert.equal(/\[redacted|%5Bredacted/i.test(res.script!), false, res.script ?? "")
  })
})

describe('CA-W2 Audit #6 D21: framework routing headers are never sealed as capabilities', () => {
  test('a Server Action selector seen in an earlier response stays a literal header with no value_binding edge', () => {
    const ORIGIN = 'https://app.example.test'
    const ACTION = '7f3a9c1e2b4d6f8a0c1e3b5d7f9a1c3e5b7d9f1a'
    const exchanges: RecordedRequestExchange[] = [
      { exchangeId: 'p1', origin: ORIGIN, method: 'GET', pathAndQuery: '/dashboard', status: 200, responseJson: { actions: { save: ACTION } }, timestampMs: 1 },
      { exchangeId: 'p2', origin: ORIGIN, method: 'POST', pathAndQuery: '/dashboard', status: 200, requestHeaders: { 'Next-Action': ACTION, 'Content-Type': 'text/plain;charset=UTF-8' }, requestBody: '["x"]', timestampMs: 2 },
    ]
    const res = compileTraceToKovoVerifyScript({ submission: { title: 'action', vulnClass: 'broken_access_control', exchangeIds: ['p1', 'p2'] }, exchanges, runOrigin: ORIGIN })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    assert.equal(res.inferredBindings.some(b => b.target.includes('next-action')), false, JSON.stringify(res.inferredBindings))
    assert.equal(/ch\.seal\(|value_binding|capability:/.test(res.script!), false, res.script ?? "")
    assert.ok(res.script!.includes(`"Next-Action": "${ACTION}"`), res.script ?? "")
  })
})

describe('CA-W2 Audit #8 D7: dyn-dependent control gets its own fresh unique identifier', () => {
  test('control placed after a read-only bootstrap hop uses uniq_N_ctrl; probe keeps uniq_N', async () => {
    const ORIGIN = 'https://app.example.test'
    const exchanges: RecordedRequestExchange[] = [
      { exchangeId: 'e1', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/signup/bootstrap', status: 200, responseJson: { cohort: 'spring-intake' }, timestampMs: 1 },
      { exchangeId: 'e2', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/register', status: 201, requestJson: { email: 'qa-reg-1@example.test', cohort: 'spring-intake' }, responseJson: { id: 'usr_5512' }, timestampMs: 2 },
    ]
    const res = compileTraceToKovoVerifyScript({ submission: { title: 'register', vulnClass: 'broken_access_control', exchangeIds: ['e1', 'e2'] }, exchanges, runOrigin: ORIGIN })
    assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
    assert.ok(res.warnings.some(w => w.includes('depends on dynamic value(s) from read-only hop(s)')), 'fixture exercises the ctrlUsesDyn branch')
    const sent: Array<{ arm: string; body: Record<string, string> }> = []
    let n = 0
    const send = (arm: string) => async (_target: unknown, opts: Record<string, unknown> = {}) => {
      n += 1; sent.push({ arm, body: opts.body as Record<string, string> })
      return { exchangeId: `ex_${n}`, status: arm === 'control' ? 401 : 200, json: { cohort: 'spring-intake' }, headers: {}, body: '{}' }
    }
    const fn = new Function(res.script!.replace(/^export default\s+/, 'return '))() as (ctx: Record<string, unknown>) => Promise<unknown>
    await fn({
      nonce: 'a1b2c3d4e5f60718', http_send: send('control'),
      chain: () => ({ control: () => undefined, step: send('probe'), seal: async () => 'cap:x', edge: () => undefined, prove: async () => ({ reason: 'ok' }) }),
      result: (r: unknown) => r,
    })
    const ctrl = sent.find(s => s.arm === 'control' && s.body)!, probe = sent.filter(s => s.arm === 'probe' && s.body).at(-1)!
    assert.equal(probe.body.email, 'qa-reg-1a1b2c3d4@example.test')
    assert.equal(ctrl.body.email, 'qa-reg-1ca1b2c3d4@example.test')
    assert.notEqual(ctrl.body.email, probe.body.email)
    assert.equal(ctrl.body.cohort, 'spring-intake', 'dynamic read-only value still flows into the control')
  })
})

describe('CA-W2 Audit #8 D1/D3: 2-persona owner→attacker IDOR drafts', () => {
  const ORIGIN = 'https://api.example.test'
  const mk = (ex: Partial<BrokerExchangeRecord> & Pick<BrokerExchangeRecord, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>): BrokerExchangeRecord => ({ origin: ORIGIN, ...ex })

  test('user-a create is linked as the owner hop of user-b read; anon denied control is paired', () => {
    const brokerExchanges: BrokerExchangeRecord[] = [
      mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', body: { title: 'q3 plan' }, responseJson: { id: 'note_4821', title: 'q3 plan' } }),
      mk({ exchangeId: 'ex_anon_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 401 }),
      mk({ exchangeId: 'ex_read', seq: 3, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b', responseJson: { id: 'note_4821', title: 'q3 plan' } }),
    ]
    const draft = compileCausalReplayDraft({ brokerExchanges, capabilityNodes: [], terminalExchangeId: 'ex_read' })
    assert.deepEqual(draft.hops.map(h => [h.exchangeId, h.personaId]), [['ex_create', 'user-a'], ['ex_read', 'user-b']])
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.exchangeId, 'ex_anon_denied')
    assert.equal(draft.control.request.personaId, undefined)
  })

  test('same-actor denied control is still preferred over an anon one', () => {
    const brokerExchanges: BrokerExchangeRecord[] = [
      mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', responseJson: { id: 'note_4821' } }),
      mk({ exchangeId: 'ex_anon_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 401 }),
      mk({ exchangeId: 'ex_b_denied', seq: 3, method: 'GET', path: '/v1/notes/note_9999', status: 404, personaId: 'user-b' }),
      mk({ exchangeId: 'ex_read', seq: 4, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b', responseJson: { id: 'note_4821' } }),
    ]
    const draft = compileCausalReplayDraft({ brokerExchanges, capabilityNodes: [], terminalExchangeId: 'ex_read' })
    assert.equal(draft.control.exchangeId, 'ex_b_denied')
  })

  test('elevated or multi-tenant owners, unrelated objects, and other-persona denied controls are never linked', () => {
    for (const owner of ['admin', 'user-a__tenant2']) {
      const draft = compileCausalReplayDraft({
        brokerExchanges: [
          mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: owner, responseJson: { id: 'note_4821' } }),
          mk({ exchangeId: 'ex_read', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b' }),
        ],
        capabilityNodes: [], terminalExchangeId: 'ex_read',
      })
      assert.deepEqual(draft.hops.map(h => h.exchangeId), ['ex_read'], owner)
    }
    const unrelated = compileCausalReplayDraft({
      brokerExchanges: [
        mk({ exchangeId: 'ex_create', seq: 1, method: 'POST', path: '/v1/notes', status: 201, personaId: 'user-a', responseJson: { id: 'note_1111' } }),
        mk({ exchangeId: 'ex_c_denied', seq: 2, method: 'GET', path: '/v1/notes/note_4821', status: 403, personaId: 'user-c' }),
        mk({ exchangeId: 'ex_read', seq: 3, method: 'GET', path: '/v1/notes/note_4821', status: 200, personaId: 'user-b' }),
      ],
      capabilityNodes: [], terminalExchangeId: 'ex_read',
    })
    assert.deepEqual(unrelated.hops.map(h => h.exchangeId), ['ex_read'])
    assert.equal(unrelated.control.source, 'synthesized', 'a different named persona denied control is not borrowed')
  })
})
