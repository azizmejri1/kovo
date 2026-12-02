/**
 * V9 broker-policy caller layer (dogfood run 8de9d638 regressions):
 *   1. Persona `originAllowlist` flows GridPrincipal -> system prompt and pre-validates http_send with an actionable
 *      ORIGIN_NOT_IN_PERSONA_ALLOWLIST error (zero wire bytes), plus a STOP directive after repeated denials.
 *   2. Header-ownership denials (caller Cookie/Authorization) get distinct recovery hints, are classified from the REAL
 *      broker admission messages, and deterministic ones are rejected before the broker (no `broker.denied` noise).
 *   3. The global Wave 1 + 2 turn cap scales with approved-origin count (21 hosts no longer starve at 136) and pure
 *      policy-rejection turns are credited back (bounded) instead of burning Wave 2's budget.
 *   4. Per-origin Workflow cards carry their hostname and v9 advances `run.phase` to `investigation`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker, type BrokerHttpRequest, type Grant } from '../src/server/boundary/transport/broker.ts'
import { validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import {
  classifyBrokerDenialMessage, computeV9TotalTurnCap, findDeterministicHeaderViolation, isPolicyOnlySummary, notePolicyDenial,
  personaAllowsOrigin, renderPolicyRecovery, V9_MAX_POLICY_ONLY_TURN_CREDIT, V9_MAX_TOTAL_TURNS, V9_MIN_TOTAL_TURNS, V9BrokerPolicyRejection,
} from '../src/server/v9/broker-policy.ts'
import { buildV9LiveSeam, type V9LiveSeamHost } from '../src/server/v9/live-adapters.ts'
import { assertV9BrokerAdmissible, v9OriginSweepTitle, v9PersonaOriginScope } from '../src/server/v9/live-seam-helpers.ts'
import { OPTION7_PI_TOOLS } from '../src/server/v9/live-turn-driver.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7RunResult } from '../src/server/v9/index.ts'
import type { Option7TurnRecord } from '../src/server/v9/live-transcript-writer.ts'
import { buildDiscoveredCapabilities } from '../src/server/v9/option7-tools.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ACADEMY = 'https://academy.example.test'
const APEX = 'https://example.test'
const API = 'https://api.example.test'

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
})
const PRINCIPALS: GridPrincipal[] = [
  { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  { id: 'user-a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ACADEMY, APEX] },
]

type Summary = Record<string, unknown>
const parse = (s: string): Summary => JSON.parse(s) as Summary

interface EngineScenario {
  readonly turnDriver: (turn: number) => readonly InvestigatorAction[]
  readonly transport?: (req: { origin: string; headers: Record<string, string> }) => Promise<{ status: number; exchangeId: string; bodyText?: string }>
  readonly origins?: readonly string[]
  readonly maxTotalTurns?: number
  readonly deadlineMinutes?: number
}

async function runScenario(s: EngineScenario): Promise<{ result: Option7RunResult; records: Option7TurnRecord[]; wire: string[]; systemPrompts: string[] }> {
  const records: Option7TurnRecord[] = [], wire: string[] = [], systemPrompts: string[] = []
  const startedAt = 1_700_000_000_000
  const origins = s.origins ?? [ACADEMY, APEX, API]
  const result = await runOption7V9Engine({
    runId: `run_v9_policy_${randomUUID().slice(0, 8)}`,
    allowedOrigins: [...origins],
    routes: [route(ACADEMY, 'POST', '/v1/courses/:id/enroll'), route(API, 'GET', '/v1/users/:id')],
    principals: PRINCIPALS, maxTurnsPerBranch: 24, assetConcurrency: 1, maxAssets: 1,
    now: () => startedAt + 60_000,
    deadlineMs: startedAt + (s.deadlineMinutes ?? 30) * 60_000, runStartedAtMs: startedAt,
    ...(s.maxTotalTurns !== undefined ? { maxTotalTurns: s.maxTotalTurns } : {}),
    transport: async req => { wire.push(`${req.origin} ${req.method} ${req.path}`); return s.transport ? s.transport(req) : { status: 200, exchangeId: `ex_${wire.length}`, bodyText: '{"ok":true}' } },
    verifier: async () => ({ verified: false, reason: 'missing cross-principal differential control' }),
    onTurn: rec => { records.push(rec) },
    turnDriver: async req => {
      const sys = req.messages.find(m => m.role === 'system')?.content
      if (sys && req.turn === 1) systemPrompts.push(sys)
      return req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation')) ? [{ tool: 'complete', summary: 'w2' }] : s.turnDriver(req.turn)
    },
  })
  return { result, records, wire, systemPrompts }
}

const entryResults = (records: readonly Option7TurnRecord[], tool = 'http_send'): Summary[] =>
  records.flatMap(r => r.entries).filter(e => e.tool === tool).map(e => parse(e.result))

test('1: persona originAllowlist renders in the system prompt and pre-validates http_send with an actionable, zero-wire error + STOP after repeats', async () => {
  const offList = (): readonly InvestigatorAction[] => [{ tool: 'http_send', principalId: 'user-a', origin: API, method: 'GET', path: '/v1/users/7' }]
  const { records, wire, systemPrompts, result } = await runScenario({ turnDriver: turn => (turn <= 4 ? offList() : [{ tool: 'complete', summary: 'done' }]) })
  const prompt = systemPrompts[0] ?? ''
  assert.ok(prompt.includes(`user-a: role=member`) && prompt.includes(`valid ONLY on: ${ACADEMY}, ${APEX}; use principalId="anon" for all other origins`), `persona scope must render:\n${prompt}`)
  assert.ok(prompt.includes('NEVER pass Cookie or Authorization in headers'), 'persona section must forbid caller auth headers')
  assert.equal(wire.length, 0, 'off-allowlist persona requests must never reach the transport/broker')
  const results = entryResults(records)
  assert.equal(results.length, 4)
  for (const r of results) {
    assert.equal(r.errorCode, 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST', JSON.stringify(r))
    assert.equal(r.wireSent, false)
    assert.match(String(r.message), new RegExp(`Persona user-a is only valid on \\[${ACADEMY}, ${APEX}\\], not ${API}`))
    assert.match(String(r.hint), /Retry with principalId="anon".*Do NOT retry user-a on this origin/)
  }
  assert.equal(results[0]!.stop, undefined)
  assert.equal(results[1]!.stop, undefined)
  assert.match(String(results[2]!.stop), /^STOP: repeated broker policy denial \(origin_not_in_persona_allowlist\) on api\.example\.test x3/)
  assert.ok(String(results[3]!.hint).startsWith('STOP:'), 'STOP directive leads the hint once repeated')
  assert.equal(result.policyDenials, 4)

  // In-scope persona + anon on the off-list origin both go to the wire.
  const ok = await runScenario({ turnDriver: turn => turn === 1
    ? [{ tool: 'http_send', principalId: 'user-a', origin: ACADEMY, method: 'GET', path: '/v1/me' }, { tool: 'http_send', principalId: 'anon', origin: API, method: 'GET', path: '/v1/users/7' }]
    : [{ tool: 'complete', summary: 'done' }] })
  assert.deepEqual(ok.wire, [`${ACADEMY} GET /v1/me`, `${API} GET /v1/users/7`])
})

/** Drive the real RequestBroker with a persona whose originAllowlist excludes API; returns the thrown denial. */
async function realBrokerAllowlistDenial(): Promise<unknown> {
  const wire: string[] = [], denied: string[] = []
  const persona: ResolvedPersona = {
    id: 'persona_user_a', handle: 'user-a', roleLabel: 'member', originAllowlist: [ACADEMY, APEX], authKind: 'bearer',
    headerName: null, secret: `opaque-${randomUUID()}`, canaryMarkers: [],
  }
  const broker = new RequestBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async url => { wire.push(url.origin); return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' } },
  })
  const grant: Grant = {
    origin: ACADEMY, tier: 2, maxRpsPerOrigin: 20, personas: new Map([[persona.handle, persona]]), secrets: [],
    canRead: origin => [ACADEMY, APEX, API].includes(origin),
    audit: (outcome, origin) => { if (outcome === 'denied') denied.push(origin) },
  }
  try {
    await broker.executeHttp({ origin: API, method: 'GET', pathAndQuery: '/v1/users/7', persona: 'user-a' }, grant, AbortSignal.timeout(5_000))
    return new Error('broker admitted an off-allowlist persona request')
  } catch (e) {
    assert.deepEqual(wire, [], 'off-allowlist persona denial must send zero wire bytes')
    assert.deepEqual(denied, [API], 'broker must audit the off-allowlist denial')
    return e
  }
}

test('2: formatToolError emits distinct recovery hints for broker header/allowlist denials (classified from the REAL broker messages) + repeat STOP', async () => {
  const cookie = validateCallerHeaders({ Cookie: 'sid=1' }), auth = validateCallerHeaders({ Authorization: 'Bearer opaque-persona-token' })
  assert.ok(!cookie.ok && !auth.ok)
  assert.deepEqual(classifyBrokerDenialMessage(cookie.reason), { reason: 'header_cookie_direct', header: 'Cookie' })
  assert.deepEqual(classifyBrokerDenialMessage(auth.reason), { reason: 'header_auth_direct', header: 'Authorization' })
  // Drift guard: the REAL broker's persona allowlist denial (off-allowlist origin, zero wire bytes) must stay classifiable.
  const brokerDenial = await realBrokerAllowlistDenial()
  assert.ok(brokerDenial instanceof BrokerDenied, `broker must deny an off-allowlist persona request: ${String(brokerDenial)}`)
  assert.deepEqual(classifyBrokerDenialMessage(brokerDenial.message), { reason: 'origin_not_in_persona_allowlist' },
    `broker allowlist denial message changed — update classifyBrokerDenialMessage: ${brokerDenial.message}`)
  assert.deepEqual(classifyBrokerDenialMessage(`Origin ${API} is not in persona "user-a" originAllowlist.`), { reason: 'origin_not_in_persona_allowlist' })
  assert.equal(classifyBrokerDenialMessage('Live HTTP requests are disabled in Tier 0 (offline prepared mode).'), null)

  const denial = (message: string) => Object.assign(new Error(message), { name: 'BrokerDenied' })
  const reasons = [cookie.reason, auth.reason, `Origin ${API} is not in persona "user-a" originAllowlist.`]
  let callIdx = 0
  const { records, result } = await runScenario({
    transport: async () => { throw denial(reasons[Math.min(callIdx++, 2)]!) },
    turnDriver: turn => turn <= 3
      ? [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'GET', path: '/v1/a', headers: { Cookie: 'sid=1' } }]
      : turn <= 4 ? [{ tool: 'http_send', principalId: 'user-a', origin: API, method: 'GET', path: '/v1/b' }]
        : [{ tool: 'complete', summary: 'done' }],
  })
  const results = entryResults(records)
  const codes = results.map(r => r.errorCode)
  // Turn 1: Cookie (generic BrokerDenied is never emitted for these classes).
  assert.ok(!codes.includes('BROKER_DENIED'), `policy denials must never collapse into BROKER_DENIED: ${codes.join(',')}`)
  assert.equal(codes[0], 'HEADER_COOKIE_DIRECT')
  assert.match(String(results[0]!.hint), /NEVER pass Cookie in headers.*principalId/)
  assert.equal(codes[1], 'HEADER_AUTH_DIRECT')
  assert.match(String(results[1]!.hint), /NEVER pass Authorization\/Proxy-Authorization in headers/)
  assert.equal(codes[2], 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST')
  assert.ok(result.policyDenials >= 3)

  // Distinct hints per reason; repeat-denial breaker is per (branch, host, reason).
  const hints = new Set((['header_cookie_direct', 'header_auth_direct', 'origin_not_in_persona_allowlist', 'forbidden_header'] as const)
    .map(reason => renderPolicyRecovery({ reason, origin: API, principalId: 'user-a', header: 'Host', originAllowlist: [ACADEMY] }).hint))
  assert.equal(hints.size, 4)
  const scope = {}
  assert.equal(notePolicyDenial(scope, 'b1', API, 'header_cookie_direct').stop, undefined)
  assert.equal(notePolicyDenial(scope, 'b1', `${API}/x`, 'header_cookie_direct').stop, undefined)
  assert.equal(notePolicyDenial(scope, 'b2', API, 'header_cookie_direct').stop, undefined, 'other branches keep their own counter')
  assert.equal(notePolicyDenial(scope, 'b1', API, 'header_auth_direct').stop, undefined, 'other reasons keep their own counter')
  assert.match(String(notePolicyDenial(scope, 'b1', API, 'header_cookie_direct').stop), /STOP: .*header_cookie_direct.* api\.example\.test x3/)
})

test('2b: deterministic broker header/allowlist denials are rejected BEFORE the broker in the live seam; tool schema + capability hints never instruct raw auth headers', async () => {
  const persona = new Map([['user-a', { originAllowlist: [`${ACADEMY}`, `${APEX}/`] }]])
  assert.throws(() => assertV9BrokerAdmissible(persona, API, 'user-a', {}), (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'origin_not_in_persona_allowlist' && e.originAllowlist?.join(',') === `${ACADEMY},${APEX}`)
  assert.doesNotThrow(() => assertV9BrokerAdmissible(persona, APEX, 'user-a', {}), 'normalized allowlist entries admit their origin')
  assert.throws(() => assertV9BrokerAdmissible(persona, API, undefined, { cookie: 'sid=1' }), (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'header_cookie_direct')
  assert.throws(() => assertV9BrokerAdmissible(persona, API, undefined, { Host: 'evil' }), (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'forbidden_header')
  assert.doesNotThrow(() => assertV9BrokerAdmissible(persona, API, undefined, { Authorization: 'Bearer x' }), 'Authorization stays a broker decision (observed/self-minted bearers may be admitted)')
  assert.equal(findDeterministicHeaderViolation({ Authorization: 'x' }, { includeAuthorization: true })?.reason, 'header_auth_direct')
  assert.deepEqual(v9PersonaOriginScope({ originAllowlist: ['https://Academy.Example.test/', 'not a url'] }), { originAllowlist: [ACADEMY] })
  assert.equal(personaAllowsOrigin(undefined, API), true)
  assert.equal(personaAllowsOrigin([], API), false)

  const http = OPTION7_PI_TOOLS.find(t => t.name === 'http_send')!
  assert.match(http.description, /NEVER pass Cookie or Authorization in headers/)
  assert.match(http.description, /authenticate via principalId/)
  assert.match(OPTION7_PI_TOOLS.find(t => t.name === 'race_burst')!.description, /NEVER pass Cookie or Authorization in headers/)

  const vault = new Map([['cap1', { transport: { kind: 'cookie' as const } }], ['cap2', { transport: { kind: 'bearer' as const } }]])
  const caps = buildDiscoveredCapabilities(['cap1', 'cap2'], () => ({ kind: 'session' }), vault, [])
  assert.ok(!/header Cookie:/.test(caps[0]!.usageHint) && /broker-owned/.test(caps[0]!.usageHint), caps[0]!.usageHint)
  assert.ok(!/header Authorization:/.test(caps[1]!.usageHint), caps[1]!.usageHint)

  assert.equal(isPolicyOnlySummary(JSON.stringify({ ok: false, errorCode: 'HEADER_COOKIE_DIRECT', wireSent: false })), true)
  assert.equal(isPolicyOnlySummary(JSON.stringify({ ok: false, errorCode: 'TRANSPORT_ERROR', wireSent: false })), false)
  assert.equal(isPolicyOnlySummary(JSON.stringify({ status: 200, wireSent: true })), false)
})

test('3: global turn cap scales with origin count (21 hosts no longer starve Wave 2 at 136) and pure policy turns are credited back (bounded)', async () => {
  assert.equal(computeV9TotalTurnCap(9.75, 21), 388, '9.75m x 21 hosts: 136 + 252')
  assert.ok(computeV9TotalTurnCap(9.75, 21) > 136)
  assert.equal(computeV9TotalTurnCap(9.75, 1), V9_MIN_TOTAL_TURNS, 'single-origin short runs get the floor')
  assert.equal(computeV9TotalTurnCap(30, 1), 432, 'single-origin 30m never shrinks below the legacy 420')
  assert.equal(computeV9TotalTurnCap(120, 40), V9_MAX_TOTAL_TURNS, 'finite DoS ceiling')
  assert.equal(computeV9TotalTurnCap(0, 21), 0)
  assert.equal(computeV9TotalTurnCap(-5, 21), 0)
  for (const minutes of [1, 5, 9.75, 20, 30, 45, 90]) for (const origins of [0, 1, 2, 21, 60]) {
    const cap = computeV9TotalTurnCap(minutes, origins)
    assert.ok(cap >= Math.min(420, Math.floor(minutes * 14)) && cap <= V9_MAX_TOTAL_TURNS, `${minutes}m/${origins} -> ${cap}`)
  }

  const hosts = Array.from({ length: 21 }, (_, i) => (i === 0 ? ACADEMY : i === 1 ? API : `https://h${i}.example.test`))
  const wide = await runScenario({ origins: hosts, deadlineMinutes: 9.75, turnDriver: () => [{ tool: 'complete', summary: 'done' }] })
  assert.equal(wide.result.wave2?.turnCap, 388, JSON.stringify(wide.result.wave2))

  // 5 pure policy-rejection turns under an explicit cap of 3 are not charged; the same 5 turns on the wire are.
  const policyTurns = await runScenario({ maxTotalTurns: 3, turnDriver: turn => turn <= 5
    ? [{ tool: 'http_send', principalId: 'user-a', origin: API, method: 'GET', path: `/v1/users/${turn}` }] : [{ tool: 'complete', summary: 'done' }] })
  assert.equal(policyTurns.result.wave2?.policyOnlyTurns, 5)
  assert.ok(!String(policyTurns.result.wave2?.skippedReason ?? '').includes('global turn cap'), JSON.stringify(policyTurns.result.wave2))
  const wireTurns = await runScenario({ maxTotalTurns: 3, turnDriver: turn => turn <= 5
    ? [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: `/v1/users/${turn}`, body: '{}' }] : [{ tool: 'complete', summary: 'done' }] })
  assert.equal(wireTurns.result.wave2?.policyOnlyTurns, 0)
  assert.match(String(wireTurns.result.wave2?.skippedReason), /global turn cap 3 reached/)
  assert.ok(V9_MAX_POLICY_ONLY_TURN_CREDIT > 0 && Number.isFinite(V9_MAX_POLICY_ONLY_TURN_CREDIT), 'policy-turn credit stays finite')
})

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) { prev.set(k, process.env[k]); if (v === undefined) delete process.env[k]; else process.env[k] = v }
  return () => { for (const [k, v] of prev) { if (v === undefined) delete process.env[k]; else process.env[k] = v } }
}

test('4: per-origin sweep cards are named by hostname, v9 advances run.phase to investigation, and caller Cookie never reaches the broker', async () => {
  assert.equal(v9OriginSweepTitle('https://api.example.test'), 'Option 7 v9 · api.example.test')
  assert.equal(v9OriginSweepTitle('not a url'), 'Option 7 v9 Origin Sweep')

  const APP = 'https://app.example.test'
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-policy-'))
  const restoreEnv = applyEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: undefined, KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-Policy-Inert', endpoint: 'http://127.0.0.1:9/v1', model: 'kovo-v9-inert', protocol: 'responses',
      key: `sk-v9-policy-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, { environment: 'public', seeds: [APP, API], tier: 2, budgetRequests: 500 })
    storage.updateRun(setup.runId, { status: 'running', phase: 'threat_model' })
    const brokerCalls: BrokerHttpRequest[] = []
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        brokerCalls.push(req)
        return { origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery, personaHandle: null,
          status: 200, mediaType: 'text/plain', reqHeaders: {}, respHeaders: { 'content-type': 'text/plain' }, body: 'ok', durationMs: 1 }
      },
    }
    const ac = new AbortController()
    const host: V9LiveSeamHost = {
      storage, broker: broker as never, canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: ac.signal, permitted: () => true,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
    }
    const seam = buildV9LiveSeam(host, storage.run(setup.runId))
    assert.equal(storage.run(setup.runId).phase, 'investigation', 'v9 start must advance the Workflow top bar to 3/5 Investigation')
    assert.ok(seam.v9Transport)
    await assert.rejects(seam.v9Transport!({ origin: API, method: 'GET', path: '/', headers: { Cookie: 'sid=1' } }),
      (e: unknown) => e instanceof V9BrokerPolicyRejection && e.reason === 'header_cookie_direct')
    assert.equal(brokerCalls.length, 0, 'deterministic header-ownership denial must not reach the broker')
    assert.equal((await seam.v9Transport!({ origin: APP, method: 'GET', path: '/', headers: {} })).status, 200)
    assert.equal((await seam.v9Transport!({ origin: API, method: 'GET', path: '/', headers: {} })).status, 200)
    seam.onComplete?.({ turnsExecuted: 1, confirmedFindings: [], notes: [] } as unknown as Option7RunResult)
    const titles = storage.runDetail(setup.runId).assignments.map(a => a.title)
    // The primary origin reuses the engine card; every other probed origin gets a hostname-named sweep card.
    assert.ok(titles.includes('Option 7 v9 · api.example.test') || titles.includes('Option 7 v9 · app.example.test'), `per-origin sweep card must carry its hostname: ${titles.join(' | ')}`)
    assert.ok(!titles.includes('Option 7 v9 Origin Sweep'), titles.join(' | '))
    assert.equal(storage.run(setup.runId).phase, 'complete')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})
