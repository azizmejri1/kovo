/**
 * CA-W3-B — fast hermetic guards for the live Next.js Server Action capture seam (non-kernel):
 *   1. `extractNextActionResponseCapture` stores ONLY allowlisted response headers + a capped, redacted body on
 *      `Next-Action` exchanges, and nothing at all on plain exchanges (zero memory bloat).
 *   2. Exchanges recorded through that capture pair as observed semantic controls in `compileCausalReplayDraft`, and the
 *      emitted `http_chain` control step honors `control.expectedStatus` (`[303]` / `[200]`) instead of a hardcoded
 *      `[401, 403, 404]`, while plain REST controls keep `[401, 403, 404]`.
 *   3. End-to-end through `runOption7V9Engine`: `http_send` records the capture live and `verify_chain` hands the verifier
 *      a draft whose control step expects the observed Next.js denial status.
 * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'

import { compileCausalReplayDraft, type BrokerExchangeRecord, type CompiledReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/v9/index.ts'
import type { EngineHttpResponse } from '../src/server/v9/option7-coordinator.ts'
import { extractNextActionResponseCapture, MAX_NEXT_ACTION_RESPONSE_BODY_CHARS } from '../src/server/v9/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

const ORIGIN = 'https://app.example.test'
const PATH = '/workspace/settings'
const ACTION = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const FLIGHT_CT = 'text/x-component; charset=utf-8'
const ENVELOPE = '0:{"a":"$@1","f":"","b":"build-1"}'
const REQ_BODY = '[{"projectId":"prj_7c21"}]'
const actionReq = (): Record<string, string> => ({ 'next-action': ACTION, 'Content-Type': 'text/plain;charset=UTF-8', Accept: 'text/x-component' })
const SUCCESS_BODY = `${ENVELOPE}\n1:{"ok":true,"projectId":"prj_7c21"}\n`
const DENIAL_BODY = `${ENVELOPE}\n1:{"error":"Unauthorized"}\n`

/** Simulates `recordExchange` capturing a live response through the shared helper. */
const recorded = (over: Partial<BrokerExchangeRecord>, resHeaders: Record<string, string>, resBody: string): BrokerExchangeRecord => {
  const base: BrokerExchangeRecord = { exchangeId: 'ex', seq: 1, origin: ORIGIN, method: 'POST', path: PATH, status: 200, headers: actionReq(), body: REQ_BODY, ...over }
  return { ...base, ...extractNextActionResponseCapture(base.headers, resHeaders, resBody) }
}
const controlStep = (draft: CompiledReplayDraft) => draft.replaySpec.steps.find(step => step.role === 'control')

describe('CA-W3-B extractNextActionResponseCapture', () => {
  test('captures only allowlisted lowercase headers and a capped body on Next-Action exchanges (case-insensitive request header)', () => {
    const cap = extractNextActionResponseCapture(
      { 'NEXT-ACTION': ACTION },
      { 'Content-Type': FLIGHT_CT, 'X-Action-Redirect': '/sign-in;push', Location: '/sign-in', 'x-nextjs-redirect': '/sign-in', 'Set-Cookie': 'sid=abc', 'X-Powered-By': 'Next.js' },
      'x'.repeat(10 * MAX_NEXT_ACTION_RESPONSE_BODY_CHARS),
    )
    assert.deepEqual(Object.keys(cap.responseHeaders ?? {}).sort(), ['content-type', 'location', 'x-action-redirect', 'x-nextjs-redirect'])
    assert.equal(cap.responseBody?.length, MAX_NEXT_ACTION_RESPONSE_BODY_CHARS)
  })

  test('non-Next-Action exchanges capture nothing (zero memory bloat), as do empty/invalid selectors', () => {
    const cases: Array<Record<string, string> | undefined> = [undefined, {}, { 'Content-Type': 'application/json' }, { 'Next-Action': '   ' }]
    for (const reqHeaders of cases) {
      assert.deepEqual(extractNextActionResponseCapture(reqHeaders, { 'content-type': FLIGHT_CT }, DENIAL_BODY), {}, JSON.stringify(reqHeaders))
    }
  })

  test('named secrets are redacted from the captured body and header values; lazy secret thunks are only invoked for Next-Action', () => {
    const secret = 'sess-0123456789abcdef'
    let calls = 0
    const thunk = () => { calls += 1; return [{ value: secret, placeholder: 'cap:cap1' }, { value: '', placeholder: 'cap:empty' }] }
    assert.deepEqual(extractNextActionResponseCapture({ 'Content-Type': 'application/json' }, {}, secret, thunk), {})
    assert.equal(calls, 0)
    const cap = extractNextActionResponseCapture({ 'Next-Action': ACTION }, { location: `/sign-in?t=${secret}` }, `1:{"token":"${secret}"}`, thunk)
    assert.equal(calls, 1)
    assert.ok(!cap.responseBody?.includes(secret) && !cap.responseHeaders?.location?.includes(secret))
    assert.ok(cap.responseBody?.includes('cap:cap1'))
  })
})

describe('CA-W3-B emitted control step honors control.expectedStatus', () => {
  const terminal = () => recorded({ exchangeId: 'ex_term', seq: 10, personaId: 'user-a' }, { 'content-type': FLIGHT_CT, 'set-cookie': 'sid=x' }, SUCCESS_BODY)
  const compile = (ctrl: BrokerExchangeRecord) =>
    compileCausalReplayDraft({ brokerExchanges: [ctrl, terminal()], capabilityNodes: [], terminalExchangeId: 'ex_term' })

  test('303 X-Action-Redirect to sign-in control emits expectedStatus [303]', () => {
    const draft = compile(recorded({ exchangeId: 'ex_ctrl', seq: 5, status: 303 }, { 'X-Action-Redirect': '/sign-in;push' }, ''))
    assert.equal(draft.control.nextActionDenial, 'auth_redirect')
    assert.deepEqual(controlStep(draft)?.expectedStatus, [303])
  })

  test('200 text/x-component Unauthorized control emits expectedStatus [200]', () => {
    const draft = compile(recorded({ exchangeId: 'ex_ctrl', seq: 5, status: 200 }, { 'Content-Type': FLIGHT_CT }, DENIAL_BODY))
    assert.equal(draft.control.nextActionDenial, 'rsc_auth_denial')
    assert.deepEqual(controlStep(draft)?.expectedStatus, [200])
  })

  test('plain non-Next-Action REST controls still emit [401, 403, 404] and record no response capture', () => {
    const plain = { 'Content-Type': 'application/json' }
    const ctrl = recorded({ exchangeId: 'ex_ctrl', seq: 5, method: 'GET', path: '/api/projects/prj_7c21', status: 403, headers: plain, body: undefined }, { 'content-type': 'application/json' }, '{"error":"forbidden"}')
    const term = recorded({ exchangeId: 'ex_term', seq: 10, method: 'GET', path: '/api/projects/prj_7c21', status: 200, headers: plain, body: undefined, personaId: 'user-a' }, { 'content-type': 'application/json' }, '{"id":"prj_7c21"}')
    assert.equal(ctrl.responseBody, undefined)
    assert.equal(ctrl.responseHeaders, undefined)
    const draft = compileCausalReplayDraft({ brokerExchanges: [ctrl, term], capabilityNodes: [], terminalExchangeId: 'ex_term' })
    assert.equal(draft.control.nextActionDenial, undefined)
    assert.deepEqual(controlStep(draft)?.expectedStatus, [401, 403, 404])
  })
})

describe('CA-W3-B live wiring through runOption7V9Engine', () => {
  test('http_send captures Next-Action responses and verify_chain emits the observed [303] control status', async () => {
    const route: GridRoute = { routeKey: `${ORIGIN} POST ${PATH}`, origin: ORIGIN, method: 'POST', pathTemplate: PATH, authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true }
    const principals: GridPrincipal[] = [
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'user-a', tenantId: 't-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ]
    const send = (principalId: string): InvestigatorAction => ({ tool: 'http_send', principalId, origin: ORIGIN, method: 'POST', path: PATH, headers: actionReq(), body: REQ_BODY })
    const actionsByTurn: Record<number, readonly InvestigatorAction[]> = {
      1: [send('anon')], 2: [send('user-a')], 3: [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }], 4: [{ tool: 'complete', summary: 'done' }],
    }
    const drafts: CompiledReplayDraft[] = []
    let seq = 0
    const startedAt = 1_700_000_000_000
    await runOption7V9Engine({
      runId: `run_ca_w3b_${randomUUID().slice(0, 8)}`, allowedOrigins: [ORIGIN], routes: [route], principals,
      maxTurnsPerBranch: 6, assetConcurrency: 1, maxAssets: 1, now: () => startedAt + 1_000, deadlineMs: startedAt + 10 * 60_000, runStartedAtMs: startedAt,
      transport: async (req): Promise<EngineHttpResponse> => {
        seq += 1
        return req.principalId === 'anon'
          ? { status: 303, exchangeId: `host_${seq}`, headers: { 'x-action-redirect': '/sign-in;push', 'set-cookie': 'sid=x' }, bodyText: '' }
          : { status: 200, exchangeId: `host_${seq}`, headers: { 'content-type': FLIGHT_CT }, bodyText: SUCCESS_BODY }
      },
      verifier: async ({ draft }) => { drafts.push(draft); return { verified: false, reason: 'hermetic capture only' } },
      turnDriver: async req => {
        if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) return [{ tool: 'complete', summary: 'w2' }]
        return actionsByTurn[req.turn] ?? [{ tool: 'complete', summary: 'done' }]
      },
    })
    assert.ok(drafts.length >= 1, 'verify_chain must reach the verifier with a compiled draft')
    const draft = drafts[0]!
    assert.equal(draft.control.source, 'observed')
    assert.equal(draft.control.nextActionDenial, 'auth_redirect')
    assert.deepEqual(controlStep(draft)?.expectedStatus, [303])
  })
})
