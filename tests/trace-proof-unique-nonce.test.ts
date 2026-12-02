/**
 * C7-B: replaying a recorded create/register trace must not re-submit the exploration run's
 * already-created unique identifier (duplicate -> HTTP 400 -> `terminal_exchange_not_succeeding`).
 * The compiler rebinds client-chosen unique fields on create-shaped steps to fresh per-attempt
 * values derived from the host-minted `ctx.nonce`, reused consistently by later hops.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { isCreateShapedExchange, UniqueFreshRegistry } from '../src/server/verify/script/trace-proof-unique-fresh.ts'

const ORIGIN = 'https://app.example.test'
const CREATED_EMAIL = 'kovo-qa-1@example.test'
const CREATED_USERNAME = 'qa_member_one'

function registerTrace(overrides: Partial<RecordedRequestExchange> = {}): RecordedRequestExchange[] {
  return [
    {
      exchangeId: 'e1', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/users', persona: 'user-a',
      requestJson: { email: CREATED_EMAIL, username: CREATED_USERNAME, role: 'admin' },
      status: 201, responseJson: { id: 'usr_4821', role: 'admin' }, timestampMs: 1, ...overrides,
    },
    {
      exchangeId: 'e2', origin: ORIGIN, method: 'GET', pathAndQuery: `/api/users/lookup?email=${encodeURIComponent(CREATED_EMAIL)}`,
      persona: 'user-a', status: 200, responseJson: { id: 'usr_4821', role: 'admin' }, timestampMs: 2,
    },
  ]
}

function compile(exchanges: RecordedRequestExchange[]) {
  return compileTraceToKovoVerifyScript({
    submission: { title: 'Self-registration role assignment', vulnClass: 'privilege_escalation', exchangeIds: exchanges.map(e => e.exchangeId), attackerPersona: 'user-a' },
    exchanges, allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
  })
}

interface Recorded { kind: 'control' | 'step'; target: unknown; opts: Record<string, unknown> }

async function runScript(script: string, nonce: string): Promise<Recorded[]> {
  const body = script.replace(/^export default\s+/, 'return ')
  new Script(`(function(){ ${body} })`)
  const fn = new Function(body)() as (ctx: Record<string, unknown>) => Promise<unknown>
  const calls: Recorded[] = []
  let n = 0
  const send = (kind: Recorded['kind']) => async (target: unknown, opts: Record<string, unknown> = {}) => {
    calls.push({ kind, target, opts }); n += 1
    return { exchangeId: `ex_${n}`, status: kind === 'control' ? 404 : 200, json: {}, headers: {}, body: '{}' }
  }
  await fn({
    nonce,
    chain: () => ({ control: send('control'), step: send('step'), stateTransition: () => undefined, edge: () => undefined, prove: async () => ({ reason: 'ok' }) }),
    result: (r: unknown) => r,
  })
  return calls
}

describe('C7-B create-route classification', () => {
  it('treats successful creation/signup/invite POSTs as create-shaped and never credential exchanges', () => {
    assert.equal(isCreateShapedExchange('POST', '/api/users', 201), true)
    assert.equal(isCreateShapedExchange('POST', '/api/users', 200), true)
    assert.equal(isCreateShapedExchange('post', '/auth/register?next=/', 200), true)
    assert.equal(isCreateShapedExchange('POST', '/api/orgs/42/invitations', 200), true)
    assert.equal(isCreateShapedExchange('POST', '/api/things', 201), true)
    assert.equal(isCreateShapedExchange('POST', '/api/things', 200), false)
    assert.equal(isCreateShapedExchange('POST', '/api/users', 400), false)
    assert.equal(isCreateShapedExchange('PUT', '/api/users', 201), false)
    assert.equal(isCreateShapedExchange('POST', '/api/sessions', 201), false)
    assert.equal(isCreateShapedExchange('POST', '/api/users/login', 200), false)
    assert.equal(isCreateShapedExchange('POST', '/api/password/reset', 201), false)
  })

  it('registry keeps one variable per original literal and emits nothing when unused', () => {
    const reg = new UniqueFreshRegistry()
    assert.deepEqual(reg.declarationLines(), [])
    const a = reg.register(` ${CREATED_EMAIL} `)
    assert.equal(reg.register(CREATED_EMAIL), a)
    assert.equal(reg.get(CREATED_EMAIL)?.varName, 'uniq_1')
    assert.equal(reg.substitutionMap(true).get(CREATED_EMAIL), 'uniq_1_ctrl')
  })
})

describe('C7-B compiled replay uses fresh unique identifiers', () => {
  it('rebinds create-step email/username to ctx.nonce-derived values and reuses them downstream', async () => {
    const compiled = compile(registerTrace())
    assert.equal(compiled.ok, true, compiled.uncompilableReasons.join('; '))
    const script = compiled.script!
    assert.match(script, /const _kovoUniq = String\(ctx\.nonce/)
    for (const line of script.split('\n').filter(l => l.includes('ch.step(') || l.includes('ch.control('))) {
      assert.ok(!line.includes(CREATED_EMAIL), `replayed hop must not carry the exploration email literal: ${line}`)
      assert.ok(!line.includes(`"${CREATED_USERNAME}"`), `replayed hop must not carry the exploration username literal: ${line}`)
    }
    assert.ok(!compiled.warnings.some(w => /unique-creation field/i.test(w)), 'bound unique fields must not still be flagged')

    const first = await runScript(script, 'a1b2c3d4e5f60718293a4b5c6d7e8f90')
    const second = await runScript(script, '0f1e2d3c4b5a69788796a5b4c3d2e1f0')
    const createBody = (calls: Recorded[]) => calls.find(c => c.kind === 'step' && c.target === '/api/users')!.opts.body as Record<string, string>
    const b1 = createBody(first), b2 = createBody(second)
    assert.equal(b1.email, 'kovo-qa-1a1b2c3d4@example.test')
    assert.equal(b1.username, 'qa_member_onea1b2c3d4')
    assert.equal(b1.role, 'admin', 'non-unique fields are replayed verbatim')
    assert.notEqual(b1.email, b2.email, 'each attempt (fresh nonce) creates a distinct record')
    assert.notEqual(b1.email, CREATED_EMAIL)

    const lookup = first.find(c => c.kind === 'step' && String(c.target).startsWith('/api/users/lookup'))!
    assert.equal(lookup.target, `/api/users/lookup?email=${encodeURIComponent(b1.email)}`, 'later hops reuse the same fresh identifier')
  })

  it('keeps the control body on its own fresh identifier so an open create cannot consume the terminal value', async () => {
    const compiled = compile([registerTrace()[0]!])
    assert.equal(compiled.ok, true, compiled.uncompilableReasons.join('; '))
    const calls = await runScript(compiled.script!, 'a1b2c3d4e5f60718293a4b5c6d7e8f90')
    const ctrl = calls.find(c => c.kind === 'control')!
    const step = calls.find(c => c.kind === 'step')!
    assert.equal((step.opts.body as Record<string, string>).email, 'kovo-qa-1a1b2c3d4@example.test')
    const ctrlEmail = (ctrl.opts.body as Record<string, string>).email
    assert.equal(ctrlEmail, 'kovo-qa-1ca1b2c3d4@example.test')
    assert.notEqual(ctrlEmail, CREATED_EMAIL)
  })

  it('never rewrites identifiers on credential-exchange or non-create steps', () => {
    const login = compile(registerTrace({ pathAndQuery: '/api/sessions', status: 201 }))
    assert.equal(login.ok, true)
    assert.ok(!login.script!.includes('_kovoUniq'), 'login identifiers must stay the existing account')
    const action = compile([registerTrace({ pathAndQuery: '/api/orders/ord_1/approve', status: 200 })[0]!])
    assert.ok(!action.script!.includes('_kovoUniq'))
    assert.ok(action.warnings.some(w => /unique-creation field/i.test(w)), 'unbound unique fields on non-create steps stay flagged')
  })
})
