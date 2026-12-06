/**
 * `attacker_step_invalid` witness-plan rejections name the EXACT offending exchange and its sub-cause (no persona,
 * victim persona, recorded at/after the terminal) while staying fail-closed (0 FP): every case still rejects.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  isFailure,
  planTrace,
  type ReplayTraceInput,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PROJECT_ID = 'clx9prj4victim71a'

function persona(handle: string, tenantRef: string): ResolvedPersona {
  return {
    id: `p_${handle}`,
    handle,
    roleLabel: `${handle} (${tenantRef} owner)`,
    tenantRef,
    privilege: 'owner',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  } as ResolvedPersona
}

const PERSONAS = new Map([
  ['victim_owner', persona('victim_owner', 'org-a')],
  ['attacker_owner', persona('attacker_owner', 'org-b')],
])

const transport: LiveChoreographTransport = (() => {
  throw new Error('planning must never touch the transport')
}) as unknown as LiveChoreographTransport

interface Ex {
  readonly id: string
  readonly actor: string | null
  readonly method: string
  readonly path: string
  readonly body?: unknown
  readonly response: unknown
}

function logOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog()
  exchanges.forEach((e, i) =>
    log.recordExchange({
      seq: i + 1,
      exchangeId: e.id,
      method: e.method,
      origin: ORIGIN,
      url: `${ORIGIN}${e.path}`,
      pathAndQuery: e.path,
      status: 200,
      requestHeaders: {
        'content-type': 'application/json',
        ...(e.actor ? { authorization: `Bearer tok-${e.actor}` } : {}),
      },
      rawRequestBody: e.body === undefined ? null : JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify(e.response),
      actor: e.actor,
      actorTenant: e.actor ? (PERSONAS.get(e.actor)?.tenantRef ?? null) : null,
    }),
  )
  return log
}

const SETUP: Ex = {
  id: 'hx_setup',
  actor: 'victim_owner',
  method: 'POST',
  path: '/api/projects',
  body: { name: 'quarterly roadmap notes' },
  response: { id: PROJECT_ID, name: 'quarterly roadmap notes' },
}
const TERMINAL: Ex = {
  id: 'hx_terminal',
  actor: 'attacker_owner',
  method: 'GET',
  path: `/api/projects/${PROJECT_ID}`,
  response: { id: PROJECT_ID, name: 'quarterly roadmap notes' },
}

function plan(
  exchanges: readonly Ex[],
  attackerSteps: readonly string[],
): ReturnType<typeof planTrace> {
  const input: ReplayTraceInput = {
    sourceLog: logOf(exchanges),
    exchangeIds: exchanges.map(e => e.id),
    terminalExchangeId: TERMINAL.id,
    attackerSteps,
    personas: PERSONAS,
    transport,
  }
  return planTrace(input)
}

function assertRejects(result: ReturnType<typeof planTrace>, ...needles: string[]): string {
  assert.ok(isFailure(result), 'the plan must stay fail-closed')
  assert.equal(result.failureCode, 'attacker_step_invalid')
  for (const n of needles)
    assert.ok(result.detail.includes(n), `detail names ${n}: ${result.detail}`)
  assert.ok(!result.detail.includes('tok-'), 'detail never leaks persona secrets')
  return result.detail
}

test('control: the same chain without the offending hop plans (fixture is well-formed)', () => {
  const result = plan([SETUP, TERMINAL], [TERMINAL.id])
  assert.ok(!isFailure(result), isFailure(result) ? result.detail : '')
})

test('a cited step with no authenticated persona names the step and the missing persona', () => {
  const signup: Ex = {
    id: 'hx_anon_signup',
    actor: null,
    method: 'POST',
    path: '/api/auth/signup',
    body: { email: 'new-user@example.test' },
    response: { ok: true },
  }
  const detail = assertRejects(
    plan([SETUP, signup, TERMINAL], [signup.id, TERMINAL.id]),
    'hx_anon_signup',
    'no authenticated persona',
    'attacker_owner',
  )
  assert.ok(!detail.includes('victim persona'))
})

test('a cited step sent by the victim persona names the step and the victim persona', () => {
  const victimRead: Ex = {
    id: 'hx_victim_list',
    actor: 'victim_owner',
    method: 'GET',
    path: '/api/projects',
    response: [{ id: PROJECT_ID, name: 'quarterly roadmap notes' }],
  }
  assertRejects(
    plan([SETUP, victimRead, TERMINAL], [victimRead.id, TERMINAL.id]),
    'hx_victim_list',
    'victim persona victim_owner',
    'attacker_owner',
  )
})

test('a cited step recorded after the terminal names the step and the terminal', () => {
  const late: Ex = {
    id: 'hx_late_hop',
    actor: 'attacker_owner',
    method: 'GET',
    path: '/api/me',
    response: { handle: 'attacker_owner' },
  }
  assertRejects(
    plan([SETUP, TERMINAL, late], [late.id, TERMINAL.id]),
    'hx_late_hop',
    'at or after terminal hx_terminal',
  )
})

test('an unrecorded or unapproved-actor step is named with its own sub-cause', () => {
  assertRejects(
    plan([SETUP, TERMINAL], ['hx_missing', TERMINAL.id]),
    'hx_missing',
    'not a recorded exchange',
  )
  const stranger: Ex = {
    id: 'hx_stranger',
    actor: 'unknown_persona',
    method: 'GET',
    path: '/api/me',
    response: { ok: true },
  }
  assertRejects(
    plan([SETUP, stranger, TERMINAL], [stranger.id, TERMINAL.id]),
    'hx_stranger',
    'not an approved persona',
  )
})
