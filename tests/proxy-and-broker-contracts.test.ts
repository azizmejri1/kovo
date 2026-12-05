/**
 * Proxy grid, broker policy, and duplicate-key JSON contract suite.
 *
 * Consolidates former per-ticket v9 files (broker-policy allowlist + header-ownership hints + turn budget,
 * negative-cache credential tags + HTML refresh paths, duplicate-key JSON + resource isolation, rate-limit header
 * visibility + cache-key isolation + verify gating). Each former file lives in its own `describe` block with its
 * original cases and assertions unchanged.
 */

import type { RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  BrowserSessionRefreshBlockedError,
  registerBrowserSessionPersonaFromAction,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightBrowserLike,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { collectRunModifiedPaths, isRootHtmlPostFallback } from '../src/server/boundary/auth/run-modified-paths.ts'
import type { RunWriteExchangeRow } from '../src/server/boundary/auth/run-modified-paths.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { assignments, brokerExchanges } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { isAuthBoundarySiblingLead, splitHighSignalOrigins } from '../src/server/engine/asset-origin-split.ts'
import type { CodeAuditHypothesis } from '../src/server/engine/asset-triage.ts'
import {
  callerAuthorizationCredentialTag,
  classifyBrokerDenialMessage,
  findDeterministicHeaderViolation,
  isPolicyOnlySummary,
  notePolicyDenial,
  personaAllowsOrigin,
  renderPolicyDenial,
  renderPolicyRecovery,
  SYNTHETIC_SENTINEL_RETRY,
  V9_MAX_POLICY_ONLY_TURN_CREDIT,
  V9_POLICY_DENIAL_STOP_THRESHOLD,
  V9BrokerPolicyRejection,
} from '../src/server/engine/broker-policy.ts'
import type { V9PolicyScope } from '../src/server/engine/broker-policy.ts'
import { runOption7V9Engine } from '../src/server/engine/index.ts'
import type { InvestigatorAction, Option7RunResult } from '../src/server/engine/index.ts'
import {
  assertV9BrokerAdmissible,
  v9OriginSweepTitle,
  v9PersonaOriginScope,
} from '../src/server/engine/live-seam-helpers.ts'
import type { Option7TurnRecord } from '../src/server/engine/live-transcript-writer.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { buildDiscoveredCapabilities } from '../src/server/engine/option7-tools.ts'
import {
  callerProbeVariantCredentialTag,
  checkVerifyChainTerminalStatus,
  extractRateLimitResponseHeaders,
  hasCorroboratedModernSaasLead,
} from '../src/server/engine/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { ResourceIsolationLedger } from '../src/server/engine/resource-isolation.ts'
import { buildDuplicateKeyJsonBody } from '../src/server/engine/duplicate-key-json.ts'
import { withEnv } from './helpers/with-env.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v9-broker-allowlist-and-turns.test.ts.
describe('broker-policy allowlist, header-ownership hints, and turn budget', () => {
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
      leadMarketEnabled: false,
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
      turnDriver: pinToWaveAsset(async req => {
        const sys = req.messages.find(m => m.role === 'system')?.content
        if (sys && req.turn === 1) systemPrompts.push(sys)
        return req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation')) ? [{ tool: 'complete', summary: 'w2' }] : s.turnDriver(req.turn)
      }),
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

  test('3: pure policy turns are credited back against the explicit maxTotalTurns budget (bounded)', async () => {
    // 5 pure policy-rejection turns under an explicit budget of 3 are not charged; the same 5 turns on the wire are.
    const policyTurns = await runScenario({ maxTotalTurns: 3, turnDriver: turn => turn <= 5
      ? [{ tool: 'http_send', principalId: 'user-a', origin: API, method: 'GET', path: `/v1/users/${turn}` }] : [{ tool: 'complete', summary: 'done' }] })
    assert.equal(policyTurns.result.wave2?.policyOnlyTurns, 5)
    assert.ok(!policyTurns.result.notes.some(n => n.includes('maxTotalTurns budget')), JSON.stringify(policyTurns.result.notes))
    const wireTurns = await runScenario({ maxTotalTurns: 3, turnDriver: turn => turn <= 5
      ? [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: `/v1/users/${turn}`, body: '{}' }] : [{ tool: 'complete', summary: 'done' }] })
    assert.equal(wireTurns.result.wave2?.policyOnlyTurns, 0)
    assert.ok(wireTurns.result.notes.some(n => n.includes('explicit maxTotalTurns budget 3 reached')), JSON.stringify(wireTurns.result.notes))
    assert.ok(wireTurns.result.turnsExecuted <= 3 + 1, `charged wire turns stop at the explicit budget, got ${wireTurns.result.turnsExecuted}`)
    assert.ok(V9_MAX_POLICY_ONLY_TURN_CREDIT > 0 && Number.isFinite(V9_MAX_POLICY_ONLY_TURN_CREDIT), 'policy-turn credit stays finite')
  })

  test('4: per-origin sweep cards are named by hostname, v9 advances run.phase to investigation, and caller Cookie never reaches the broker', async () => {
    assert.equal(v9OriginSweepTitle('https://api.example.test'), 'Option 7 v9 · api.example.test')
    assert.equal(v9OriginSweepTitle('not a url'), 'Option 7 v9 Origin Sweep')

    const APP = 'https://app.example.test'
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-policy-'))
    const env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: undefined, KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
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
      const host: RunComposeDeps = {
        storage, broker: broker as never, canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: ac.signal, permitted: () => true,
        personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      }
      const seam = buildLiveTestSeam(host, storage.run(setup.runId))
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
      env[Symbol.dispose]()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v9-c13-sentinel-retry-and-html-refresh.test.ts.
describe('negative-cache credential tags, origin split, and HTML refresh paths', () => {
  /**
   * C13-A class-level guards (fast, zero-LLM, hermetic):
   *  1. `http_send` negative-knowledge cache keys by `callerAuthorizationCredentialTag()`, so a cached no-header
   *     `anon` 401 never suppresses an `anon` synthetic-sentinel request on the same `(method, url)` — and anon
   *     `header_auth_direct` denials surface structured `retryWith` guidance.
   *  2. `splitHighSignalOrigins` canonicalizes origins, splits a High `sibling_diff` (`missing_gateway_vs_siblings` /
   *     `missing_auth_vs_siblings` / `header_presence_only`) origin cleanly out of a 2-origin card (even when both
   *     origins carry leads), and ranks auth-boundary sibling-diff ties ahead of surface / Next-Action counts.
   *  3. `collectRunModifiedPaths` (and `PersonaAuthManager`'s `broker_exchanges` query) ignores SSR homepage HTML
   *     fallbacks (`POST /` or `POST /?...` returning `200 text/html`), while still recording `POST /` returning
   *     `200 application/json`, `201`/`204`/`302`, non-root paths, and `PUT`/`PATCH`/`DELETE` as state-modifying.
   */

  const APP = 'https://app.example.test'
  const API = 'https://api.example.test'
  const CMS = 'https://cms.example.test'
  const SENTINEL_AUTH = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

  const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
  })

  const lead = (id: string, origin: string, extra: Record<string, unknown> = {}): CodeAuditHypothesis => ({
    id, origin, method: 'POST', pathTemplate: '/v1/relay', assetKey: 'identity_access', category: 'identity_access',
    priority: 95, summary: 'deterministic lead', leadSignal: 'confirmed_config_match', ...extra,
  } as CodeAuditHypothesis)

  // ---------------------------------------------------------------------------------------------------------------
  // 1. Negative-knowledge cache vs. anon synthetic sentinel + anon denial retryWith
  // ---------------------------------------------------------------------------------------------------------------

  test('C13-A Fix 1: http_send negative-knowledge cache never suppresses an anon synthetic-sentinel request after a cached no-header 401', async () => {
    assert.equal(callerAuthorizationCredentialTag(undefined), '')
    assert.equal(callerAuthorizationCredentialTag({ 'Content-Type': 'application/json' }), '')
    assert.equal(callerAuthorizationCredentialTag({ Authorization: SENTINEL_AUTH }), '+authz:synthetic-sentinel')
    assert.equal(callerAuthorizationCredentialTag({ authorization: '  BEARER   KOVO-INVALID-PROBE  ' }), '+authz:synthetic-sentinel')
    const customTag = callerAuthorizationCredentialTag({ Authorization: 'Bearer custom-opaque-val' })
    assert.match(customTag, /^\+authz:[0-9a-f]{12}$/)

    const wireCalls: Array<{ method: string; path: string; auth?: string }> = []
    const records: Option7TurnRecord[] = []
    const principals: GridPrincipal[] = [
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    ]
    const actionsByTurn: Record<number, readonly InvestigatorAction[]> = {
      // Turn 1: no-header anon control hits the wire and caches 401 under credentialKey="anon".
      1: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', body: '{}' }],
      // Turn 2: identical no-header anon repeat hits the negative-knowledge cache (wireSent: false).
      2: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', body: '{}' }],
      // Turn 3: anon synthetic-sentinel variant on the SAME (method, url) MUST bypass the no-header 401 cache and reach the wire.
      3: [{ tool: 'http_send', principalId: 'anon', origin: API, method: 'POST', path: '/v1/relay', headers: { Authorization: SENTINEL_AUTH }, body: '{}' }],
      4: [{ tool: 'complete', summary: 'done' }],
    }

    const startedAt = 1_700_000_000_000
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: `run_c13a_sentinel_${randomUUID().slice(0, 8)}`,
      allowedOrigins: [API],
      routes: [route(API, 'POST', '/v1/relay')],
      principals,
      maxTurnsPerBranch: 8,
      assetConcurrency: 1,
      maxAssets: 1,
      now: () => startedAt + 1_000,
      deadlineMs: startedAt + 10 * 60_000,
      runStartedAtMs: startedAt,
      transport: async req => {
        const auth = Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1]
        wireCalls.push({ method: req.method, path: req.path, ...(auth !== undefined ? { auth } : {}) })
        const accepted = auth !== undefined && auth.toLowerCase() === SENTINEL_AUTH.toLowerCase()
        return {
          status: accepted ? 200 : 401,
          exchangeId: `ex_${wireCalls.length}`,
          bodyText: accepted ? '{"ok":true,"accepted":true}' : '{"error":"missing authorization header"}',
        }
      },
      verifier: async () => ({ verified: false, reason: 'not invoked' }),
      onTurn: rec => { records.push(rec) },
      turnDriver: async req => {
        if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) {
          return [{ tool: 'complete', summary: 'w2' }]
        }
        return actionsByTurn[req.turn] ?? [{ tool: 'complete', summary: 'done' }]
      },
    })

    const httpOutcomes = records
      .flatMap(r => r.entries)
      .filter(e => e.tool === 'http_send')
      .map(e => JSON.parse(e.result) as Record<string, unknown>)

    assert.equal(httpOutcomes.length, 3, `expected 3 http_send outcomes, got ${httpOutcomes.length}`)
    assert.equal(httpOutcomes[0]!.wireSent, true)
    assert.equal(httpOutcomes[0]!.status, 401)
    assert.equal(httpOutcomes[1]!.wireSent, true, 'C17: negative knowledge is advisory, never a wire blocker')
    assert.equal(httpOutcomes[1]!.negativeCacheHit, true)
    assert.equal(httpOutcomes[1]!.previouslySeenStatus, 401)
    assert.equal(httpOutcomes[2]!.wireSent, true, `synthetic sentinel must NOT be suppressed by cached no-header 401: ${JSON.stringify(httpOutcomes[2])}`)
    assert.equal(httpOutcomes[2]!.negativeCacheHit, undefined)
    assert.equal(httpOutcomes[2]!.status, 200)

    assert.deepEqual(wireCalls, [
      { method: 'POST', path: '/v1/relay' },
      { method: 'POST', path: '/v1/relay' }, // C17: the advisory negative-cache repeat still reaches the wire
      { method: 'POST', path: '/v1/relay', auth: SENTINEL_AUTH },
    ])
  })

  test('C13-A Fix 1: anon header_auth_direct denial emits structured retryWith and preserves sentinel retry past STOP threshold', () => {
    const scope: V9PolicyScope = {
      counts: { policyDenials: 0 },
      notes: [],
      grid: { getPrincipal: () => undefined },
      allowedPrincipalIds: () => ['anon', 'user-a'],
    }
    let last = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'anon' }, 'b1')
    assert.deepEqual(last.extra.retryWith, SYNTHETIC_SENTINEL_RETRY)
    assert.match(last.hint, /^RETRY NOW:.*Authorization: Bearer kovo-invalid-probe/)
    for (let i = 1; i < V9_POLICY_DENIAL_STOP_THRESHOLD; i += 1) {
      last = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'anon' }, 'b1')
    }
    assert.match(String(last.extra.stop), /send ONLY the anon sentinel variant below/)
    assert.deepEqual(last.extra.retryWith, SYNTHETIC_SENTINEL_RETRY)

    const personaDenial = renderPolicyDenial(scope, { reason: 'header_auth_direct', origin: API, header: 'Authorization', principalId: 'user-a' }, 'b1')
    assert.equal(personaDenial.extra.retryWith, undefined, 'persona-arm Authorization denial must not suggest anon sentinel retryWith')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // 2. High sibling_diff (missing_gateway) 2-origin split + ranking + canonical origin
  // ---------------------------------------------------------------------------------------------------------------

  test('C13-A Fix 3: splitHighSignalOrigins splits a High sibling_diff (missing_gateway) origin cleanly out of a 2-origin card', () => {
    const gwLead = lead('api_gw', `${API.toUpperCase()}/`, { leadSignal: 'high_sibling_diff', anomalyKind: 'missing_gateway_vs_siblings' })
    assert.equal(isAuthBoundarySiblingLead(gwLead), true)
    assert.equal(isAuthBoundarySiblingLead(lead('hp', API, { leadSignal: 'high_sibling_diff', authStrength: 'header_presence_only' })), true)
    assert.equal(isAuthBoundarySiblingLead(lead('sca', CMS)), false)

    // Case A: 2-origin card where BOTH origins carry high-signal leads (CMS has SCA + bigger surface; API has missing_gateway).
    const routesBoth = new Map([['identity_access', [
      route(CMS, 'POST', '/a'), route(CMS, 'POST', '/b'), route(CMS, 'POST', '/c'),
      route(API, 'POST', '/v1/relay'),
    ]]])
    const hypsBoth = new Map([['identity_access', [lead('cms1', CMS), gwLead]]])
    const splitBoth = splitHighSignalOrigins(routesBoth, hypsBoth, 4, new Set(), new Map([[CMS, 2]]))
    const splitOrigins = [...splitBoth.values()].map(v => v.origin)
    assert.deepEqual(splitOrigins, [API, CMS], 'auth-boundary sibling_diff origin ranks first on equal lead count and both split cleanly out of a 2-origin card')
    assert.equal(routesBoth.has('identity_access'), false, 'emptied parent category is dropped after both origins split')
    const apiCat = [...splitBoth.entries()].find(([, v]) => v.origin === API)![0]
    assert.deepEqual(routesBoth.get(apiCat)!.map(r => r.origin), [API])
    assert.equal(hypsBoth.get(apiCat)!.length, 1)

    // Case B: 2-origin card with one plain origin (APP) and one missing_gateway origin (API); API splits while APP stays in parent.
    const routesMixed = new Map([['identity_access', [route(APP, 'GET', '/'), route(API, 'POST', '/v1/relay')]]])
    const hypsMixed = new Map([['identity_access', [gwLead]]])
    const splitMixed = splitHighSignalOrigins(routesMixed, hypsMixed, 2)
    assert.deepEqual([...splitMixed.values()].map(v => v.origin), [API])
    assert.deepEqual(routesMixed.get('identity_access')!.map(r => r.origin), [APP], 'plain origin stays in parent card')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // 3. collectRunModifiedPaths ignores SSR HTML homepage fallback while preserving real writes + DB wiring
  // ---------------------------------------------------------------------------------------------------------------

  const ex = (
    status: number,
    opts: { method?: string; pathAndQuery?: string; mediaType?: string | null; reqHeaders?: RunWriteExchangeRow['reqHeaders'] } = {},
  ): RunWriteExchangeRow => ({
    origin: APP,
    method: opts.method ?? 'POST',
    pathAndQuery: opts.pathAndQuery ?? '/',
    status,
    ...(opts.mediaType !== undefined ? { mediaType: opts.mediaType } : {}),
    ...(opts.reqHeaders !== undefined ? { reqHeaders: opts.reqHeaders } : {}),
  })

  test('C13-A Fix 2: collectRunModifiedPaths ignores POST / -> 200 text/html while keeping JSON, 201/204/3xx, non-root, and DELETE/PUT/PATCH', () => {
    assert.equal(isRootHtmlPostFallback(ex(200, { mediaType: 'text/html' })), true)
    assert.equal(isRootHtmlPostFallback(ex(200, { pathAndQuery: '/?tab=home', mediaType: 'TEXT/HTML; charset=utf-8' })), true)
    assert.equal(isRootHtmlPostFallback(ex(200, { mediaType: 'application/json' })), false)
    assert.equal(isRootHtmlPostFallback(ex(201, { mediaType: 'text/html' })), false)
    assert.equal(isRootHtmlPostFallback(ex(204, { mediaType: 'text/html' })), false)
    assert.equal(isRootHtmlPostFallback(ex(302, { mediaType: 'text/html' })), false)
    assert.equal(isRootHtmlPostFallback(ex(200, { method: 'DELETE', mediaType: 'text/html' })), false)
    assert.equal(isRootHtmlPostFallback(ex(200, { pathAndQuery: '/profile', mediaType: 'text/html' })), false)

    // Ignored SSR homepage fallbacks.
    assert.deepEqual(collectRunModifiedPaths([
      ex(200, { mediaType: 'text/html' }),
      ex(200, { pathAndQuery: '/?redirect=%2Fapp', mediaType: 'Text/HTML; charset=utf-8' }),
    ]), [])

    // Real state-modifying writes are still recorded.
    assert.deepEqual(collectRunModifiedPaths([ex(200, { mediaType: 'application/json' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(201, { mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(204, { mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(302, { mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'DELETE', mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'PUT', mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(200, { method: 'PATCH', mediaType: 'text/html' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(200, { pathAndQuery: '/settings', mediaType: 'text/html' })]), [`${APP}/settings`])
    assert.deepEqual(collectRunModifiedPaths([ex(200)]), [`${APP}/`], 'missing mediaType fails closed')
  })

  function makeStubBrowser(capture: { launches: number }) {
    return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<PlaywrightBrowserLike> => {
      capture.launches += 1
      const visited: string[] = []
      return {
        newContext: async () => ({
          addInitScript: async () => undefined,
          route: async () => undefined,
          routeWebSocket: async () => undefined,
          newPage: async () => ({
            goto: async url => { visited.push(url) },
            waitForLoadState: async () => undefined,
            waitForTimeout: async () => undefined,
            url: () => visited[visited.length - 1] ?? 'about:blank',
            on: () => undefined,
            close: async () => undefined,
          }),
          storageState: async () => ({
            cookies: [{
              name: 'app_session', value: 'rotated_cookie_c13a', domain: 'app.example.test', path: '/',
              expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const,
            }],
            origins: [],
          }),
          close: async () => undefined,
        }),
        close: async () => undefined,
      }
    }
  }

  test('C13-A Fix 2: PersonaAuthManager selects broker_exchanges.mediaType so POST / -> 200 text/html does not block refresh, while application/json does', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c13a-refresh-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir, { ftsMode: 'preview' })
    t.after(() => store.close())

    const project = store.createProject({
      requestId: randomUUID(), name: 'C13-A HTML Refresh App', seeds: [APP], environment: 'public',
    })
    const persona = registerBrowserSessionPersonaFromAction(store, {
      requestId: randomUUID(), projectId: project.id, handle: 'user-a', roleLabel: 'member',
      originAllowlist: [APP], verifyPath: '/',
      storageState: {
        cookies: [{
          name: 'app_session', value: 'seed_cookie_c13a', domain: 'app.example.test', path: '/',
          expires: -1, httpOnly: true, secure: true, sameSite: 'Lax',
        }],
        origins: [],
      },
    })
    const run = store.setEnvironmentMode(
      store.run(store.createRun(newRun.parse({
        requestId: randomUUID(), projectId: project.id, goal: 'Verify HTML POST / refresh allowance',
        capabilityTier: 2, approvedPersonaIds: [persona.id],
      })).id),
      'staging_isolated',
    )
    const assignmentId = randomUUID()
    store.db.insert(assignments).values({
      id: assignmentId, runId: run.id, phase: 'investigation', status: 'running',
      scopeRevision: run.scopeRevision, goalRevision: run.goalRevision, sessionId: 'sess-c13a',
      attempt: 1, maxTurns: 5, turnsUsed: 1, requestsUsed: 1, parentFactIds: [],
      sourceOrigins: [APP], title: 'SSR HTML POST / check', objective: 'Test', createdAt: Date.now(),
    }).run()

    const insertExchange = (method: string, pathAndQuery: string, status: number, mediaType: string) => {
      store.db.insert(brokerExchanges).values({
        id: randomUUID(), runId: run.id, assignmentId, scopeRevision: run.scopeRevision,
        origin: APP, finalOrigin: APP, redirectOrigins: [],
        method, pathAndQuery, personaHandle: 'user-a', status, mediaType,
        reqHeaders: {}, respHeaders: {}, bodyPreview: '<!doctype html>', bodySha256: '0'.repeat(64),
        secretMatches: [], durationMs: 5, createdAt: Date.now(),
      }).run()
    }

    // SSR homepage fallback on POST / -> 200 text/html must NOT block browser session refresh.
    insertExchange('POST', '/', 200, 'text/html')
    insertExchange('POST', '/?probe=1', 200, 'text/html; charset=utf-8')

    const capture = { launches: 0 }
    const authManager = new PersonaAuthManager({
      launchBrowserSession: makeStubBrowser(capture),
      resolveHost: async () => ['93.184.216.34'],
    })
    t.after(() => authManager.stopAll())

    const res = await authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id)
    assert.equal(res.adapterUsed, 'browser_session')
    assert.ok(capture.launches >= 1, 'refresh must succeed after POST / -> 200 text/html')

    // A JSON POST / -> 200 still locks out automated browser session refresh.
    insertExchange('POST', '/', 200, 'application/json')
    await assert.rejects(
      () => authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id),
      err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
    )
  })
})

// Consolidated from tests/v9-tcp-race-and-isolation.test.ts.
describe('Duplicate-key JSON bodies and resource isolation', () => {
  test('buildDuplicateKeyJsonBody preserves exact duplicate-key bytes', () => {
    const rawJson = buildDuplicateKeyJsonBody([
      ['amount', 100],
      ['currency', 'USD'],
      ['amount', 1],
    ])
    assert.equal(rawJson, '{"amount":100,"currency":"USD","amount":1}')

    assert.throws(
      () => buildDuplicateKeyJsonBody([['bad', undefined]]),
      TypeError,
    )
  })

  test('ResourceIsolationLedger tracks owned ephemeral resources and prevents concurrent write collisions', () => {
    const ledger = new ResourceIsolationLedger()

    const r1 = ledger.registerResource({
      investigatorId: 'inv-alpha',
      resourceType: 'payout',
      resourceId: 'payout-101',
      origin: 'https://app.example.test',
      createdAt: 1000,
      cleanupEndpoint: '/api/payouts/payout-101',
      metadata: { amountCents: 5000 },
    })
    const r2 = ledger.registerResource({
      investigatorId: 'inv-alpha',
      resourceType: 'order',
      resourceId: 'order-202',
      origin: 'https://app.example.test',
      createdAt: 1005,
    })
    ledger.registerResource({
      investigatorId: 'inv-beta',
      resourceType: 'deployment',
      resourceId: 'deploy-303',
      origin: 'https://app.example.test',
      createdAt: 1002,
      cleanupEndpoint: '/api/deployments/deploy-303',
    })

    assert.equal(r1.cleanupEndpoint, '/api/payouts/payout-101')
    assert.equal(r2.cleanupEndpoint, undefined)

    const alphaOwned = ledger.listOwnedResources('inv-alpha')
    assert.deepEqual(
      alphaOwned.map(r => r.resourceId),
      ['payout-101', 'order-202'],
    )
    assert.deepEqual(
      ledger.listOwnedResources('inv-beta').map(r => r.resourceId),
      ['deploy-303'],
    )
    assert.deepEqual(
      ledger.listAllResources().map(r => r.resourceId),
      ['payout-101', 'deploy-303', 'order-202'],
    )

    // Exclusive write lease acquisition prevents double mutation across investigators.
    const firstLease = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 2000 })
    assert.equal(firstLease.acquired, true)
    assert.equal(ledger.getLeaseHolder('payout-101', 2000), 'inv-alpha')

    const conflict = ledger.acquireResourceLease('inv-beta', 'payout-101', { nowMs: 2005 })
    assert.equal(conflict.acquired, false)
    assert.equal(conflict.reason, 'held_by_other')
    assert.equal(conflict.holderInvestigatorId, 'inv-alpha')

    // Same investigator may re-acquire (re-entrant lease refresh) with TTL.
    const refreshed = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 2010, ttlMs: 500 })
    assert.equal(refreshed.acquired, true)
    assert.equal(refreshed.lease.expiresAt, 2510)

    // Non-holder cannot release another investigator's lease or unregister their resource.
    assert.equal(ledger.releaseResourceLease('inv-beta', 'payout-101'), false)
    assert.equal(ledger.unregisterResource('inv-beta', 'payout-101'), false)

    // Expired TTL lease can be reclaimed cleanly by another investigator.
    assert.equal(ledger.getLeaseHolder('payout-101', 2510), null)
    const reclaimed = ledger.acquireResourceLease('inv-beta', 'payout-101', { nowMs: 2510 })
    assert.equal(reclaimed.acquired, true)
    assert.equal(ledger.getLeaseHolder('payout-101', 2515), 'inv-beta')

    // Acquire multiple leases and release all for inv-beta cleanly.
    assert.equal(ledger.acquireResourceLease('inv-beta', 'deploy-303', { nowMs: 2520 }).acquired, true)
    assert.equal(ledger.releaseAllLeases('inv-beta'), 2)
    assert.equal(ledger.getLeaseHolder('payout-101', 2525), null)
    assert.equal(ledger.getLeaseHolder('deploy-303', 2525), null)

    // Owner can unregister their own resource.
    assert.equal(ledger.unregisterResource('inv-alpha', 'order-202'), true)
    assert.deepEqual(
      ledger.listOwnedResources('inv-alpha').map(r => r.resourceId),
      ['payout-101'],
    )

    // Disposing ledger clears all state and rejects further mutations/leases.
    ledger.dispose()
    assert.equal(ledger.isDisposed, true)
    assert.deepEqual(ledger.listAllResources(), [])
    const afterDispose = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 3000 })
    assert.equal(afterDispose.acquired, false)
    assert.equal(afterDispose.reason, 'disposed')
    assert.throws(
      () =>
        ledger.registerResource({
          investigatorId: 'inv-alpha',
          resourceType: 'payout',
          resourceId: 'payout-999',
          origin: 'https://app.example.test',
        }),
      /disposed/,
    )
  })
})

// Consolidated from tests/v9-ca-w2-tools-ratelimit-and-verify-gate.test.ts.
describe('rate-limit header visibility, cache-key isolation, and verify gating', () => {
  /**
   * Behavioral guards for HTTP rate-limit header visibility, cache-key isolation,
   * GET deduplication exemptions, lead classification, and non-2xx verify_chain gating.
   *
   * Benign synthetic fixtures only; zero external network calls.
   */

  const ORIGIN_A = 'http://127.0.0.1:43201'
  const ORIGIN_B = 'http://127.0.0.1:43202'

  const ANON: GridPrincipal = {
    id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false,
  }

  const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate,
    authSchemes: [], isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
  })

  async function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
  }

  describe('1: RateLimit and Retry-After header visibility in http_send', () => {
    test('extractRateLimitResponseHeaders filters only allowlisted headers with lowercase keys', () => {
      const res = extractRateLimitResponseHeaders({
        'RateLimit': 'limit=5, remaining=4, reset=60',
        'RateLimit-Limit': '5',
        'RateLimit-Remaining': '4',
        'RateLimit-Reset': '60',
        'RateLimit-Policy': '5;w=60',
        'X-RateLimit-Limit': '5',
        'X-RateLimit-Remaining': '4',
        'X-RateLimit-Reset': '1700000060',
        'Retry-After': '30',
        'Set-Cookie': 'sid=secret',
        'Content-Type': 'application/json',
      })
      assert.deepEqual(res, {
        'ratelimit': 'limit=5, remaining=4, reset=60',
        'ratelimit-limit': '5',
        'ratelimit-remaining': '4',
        'ratelimit-reset': '60',
        'ratelimit-policy': '5;w=60',
        'x-ratelimit-limit': '5',
        'x-ratelimit-remaining': '4',
        'x-ratelimit-reset': '1700000060',
        'retry-after': '30',
      })
      assert.equal(extractRateLimitResponseHeaders({ 'Content-Type': 'application/json' }), undefined)
    })

    test('http_send includes rateLimitHeaders in tool summary for draft-7, X-RateLimit-*, and Retry-After', async () => {
      const outputs: Array<{ status?: number; rateLimitHeaders?: Record<string, string> }> = []
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_rl_headers_vis',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'GET', '/api/quota')],
        principals: [ANON],
        maxTurnsPerBranch: 4,
        assetConcurrency: 1,
        transport: async req => {
          if (req.path.includes('step=1')) {
            const headers: Record<string, string> = { 'RateLimit': 'limit=2, remaining=1, reset=60', 'X-RateLimit-Remaining': '1', 'X-Other': 'ignored' }
            return { status: 200, exchangeId: 'w_1', bodyText: '{"ok":true}', headers }
          }
          const headers: Record<string, string> = { 'Retry-After': '45', 'RateLimit-Remaining': '0' }
          return { status: 429, exchangeId: 'w_2', bodyText: '{"error":"throttled"}', headers }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/quota?step=1' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/quota?step=2' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      }))
      assert.equal(outputs.length, 2)
      assert.deepEqual(outputs[0]?.rateLimitHeaders, {
        'ratelimit': 'limit=2, remaining=1, reset=60',
        'x-ratelimit-remaining': '1',
      })
      assert.deepEqual(outputs[1]?.rateLimitHeaders, {
        'retry-after': '45',
        'ratelimit-remaining': '0',
      })
    })
  })

  describe('2: negativeCache credential key isolation for X-Forwarded-For and signature headers', () => {
    test('callerProbeVariantCredentialTag normalizes X-Forwarded-For and hashes signature headers without echoing raw values', () => {
      const a = callerProbeVariantCredentialTag({ 'X-Forwarded-For': ' 203.0.113.10 , 198.51.100.1 ' })
      const b = callerProbeVariantCredentialTag({ 'x-forwarded-for': '203.0.113.10,198.51.100.1' })
      const c = callerProbeVariantCredentialTag({ 'X-Forwarded-For': '203.0.113.11' })
      assert.equal(a, b)
      assert.notEqual(a, c)
      assert.ok(a.includes('+xff:203.0.113.10,198.51.100.1'))

      const sig1 = callerProbeVariantCredentialTag({ 'Stripe-Signature': 't=1,v1=sample_value_one' })
      const sig2 = callerProbeVariantCredentialTag({ 'Stripe-Signature': 't=1,v1=sample_value_two' })
      const hub1 = callerProbeVariantCredentialTag({ 'X-Hub-Signature-256': 'sha256=abc111' })
      assert.notEqual(sig1, sig2)
      assert.notEqual(sig1, hub1)
      assert.equal(sig1.includes('sample_value_one'), false, 'raw signature must never appear in credentialKey')
      assert.ok(sig1.startsWith('+sig:stripe-signature:'))
      assert.ok(hub1.startsWith('+sig:x-hub-signature-256:'))
      assert.equal(callerProbeVariantCredentialTag({ 'Accept': 'application/json' }), '')
    })

    test('distinct X-Forwarded-For and webhook signature probes bypass negativeCache after a 401', async () => {
      let wireCount = 0
      const outputs: Array<{ wireSent?: boolean; negativeCacheHit?: boolean; status?: number }> = []
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_neg_cache_xff_sig',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'POST', '/api/hook')],
        principals: [ANON],
        maxTurnsPerBranch: 8,
        assetConcurrency: 1,
        transport: async () => {
          wireCount += 1
          return { status: 401, exchangeId: `w_${wireCount}`, bodyText: '{"error":"unauthorized"}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', body: '{}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Forwarded-For': '203.0.113.10' }, body: '{}' }]
          if (req.turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Forwarded-For': '203.0.113.11' }, body: '{}' }]
          if (req.turn === 4) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'Stripe-Signature': 't=1,v1=aaa' }, body: '{}' }]
          if (req.turn === 5) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Hub-Signature-256': 'sha256=bbb' }, body: '{}' }]
          if (req.turn === 6) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'Stripe-Signature': 't=1,v1=aaa' }, body: '{}' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      }))
      assert.equal(wireCount, 6, 'C17: every probe reaches the wire; only the exact duplicate 6th is flagged by negativeCache')
      assert.equal(outputs.slice(0, 5).every(o => o.wireSent === true && o.negativeCacheHit === undefined), true)
      assert.equal(outputs[5]?.negativeCacheHit, true)
      assert.equal(outputs[5]?.wireSent, true)
    })

    test('rate-limited 401 route never gets blocked by negativeCache on repeated baseline or same-XFF probes', async () => {
      let wireCount = 0
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_neg_cache_rl_401',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'POST', '/api/login')],
        principals: [ANON],
        maxTurnsPerBranch: 6,
        assetConcurrency: 1,
        transport: async () => {
          wireCount += 1
          return {
            status: 401, exchangeId: `w_${wireCount}`, bodyText: '{"error":"bad_creds"}',
            headers: { 'RateLimit': `limit=5, remaining=${Math.max(0, 5 - wireCount)}, reset=60` },
          }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          if (req.turn <= 3) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/login', body: '{}' }]
          if (req.turn <= 5) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/login', headers: { 'X-Forwarded-For': '203.0.113.50' }, body: '{}' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      }))
      assert.equal(wireCount, 5, 'all 5 rate-limited 401 probes (including repeats) must reach the wire')
    })
  })

  describe('3: GET dedup skips when RateLimit headers, X-Forwarded-For, or origin XFF lead is present', () => {
    test('repeated GETs reach the wire with draft-7 RateLimit header, with X-Forwarded-For, or on origin with XFF lead', async () => {
      let wireDraft7 = 0
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_get_dedup_draft7',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'GET', '/api/items')],
        principals: [ANON],
        maxTurnsPerBranch: 5,
        assetConcurrency: 1,
        transport: async () => {
          wireDraft7 += 1
          return { status: 200, exchangeId: `d7_${wireDraft7}`, bodyText: '{"ok":true}', headers: { 'RateLimit': 'limit=5, remaining=4, reset=60' } }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => req.turn <= 3
          ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/items' }]
          : [{ tool: 'complete', summary: 'done' }],
      }))
      assert.equal(wireDraft7, 3, 'draft-7 RateLimit header must prevent GET dedup across all 3 baseline probes')

      let wireXffHdr = 0
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_get_dedup_xff_hdr',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'GET', '/api/plain')],
        principals: [ANON],
        maxTurnsPerBranch: 5,
        assetConcurrency: 1,
        transport: async () => {
          wireXffHdr += 1
          return { status: 200, exchangeId: `xh_${wireXffHdr}`, bodyText: '{"ok":true}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => req.turn <= 3
          ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/plain', headers: { 'X-Forwarded-For': '203.0.113.20' } }]
          : [{ tool: 'complete', summary: 'done' }],
      }))
      assert.equal(wireXffHdr, 3, 'explicit X-Forwarded-For header must prevent GET dedup even without response RateLimit headers')

      let wireXffLead = 0
      const xffLead = {
        id: 'h_xff', origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/burst',
        summary: 'Trust proxy rate-limit key uses X-Forwarded-For',
        anomalyKind: 'trust_proxy_rate_limit_bypass',
      } as unknown as CodeAuditHypothesis
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_get_dedup_xff_lead',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'GET', '/api/burst')],
        principals: [ANON],
        codeAuditHypotheses: [xffLead],
        maxTurnsPerBranch: 5,
        assetConcurrency: 1,
        transport: async () => {
          wireXffLead += 1
          return { status: 200, exchangeId: `xl_${wireXffLead}`, bodyText: '{"ok":true}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => req.turn <= 3
          ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/burst' }]
          : [{ tool: 'complete', summary: 'done' }],
      }))
      assert.equal(wireXffLead, 3, 'active card with XFF rate-limit lead on origin must skip GET dedup for burst baselines')

      let wirePlain = 0
      await withLocalLab(() => runOption7V9Engine({
        // Same classic investigator flow as the three non-dedup cases above: with the Lead Market, the always-live
        // full-duplex hunters and drained lead branches each replay this script on their own branch.
        leadMarketEnabled: false,
        runId: 'run_get_dedup_plain_preserved',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'GET', '/api/static')],
        principals: [ANON],
        maxTurnsPerBranch: 4,
        assetConcurrency: 1,
        transport: async () => {
          wirePlain += 1
          return { status: 200, exchangeId: `pl_${wirePlain}`, bodyText: '{"ok":true}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: pinToWaveAsset(async req => req.turn <= 2 // full-duplex hunters (Lead Market default) never replay the investigator script
          ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/static' }]
          : [{ tool: 'complete', summary: 'done' }]),
      }))
      assert.equal(wirePlain, 2, 'C17: ordinary passive GET dedup is advisory (previouslySeenStatus), never a wire blocker')
    })
  })

  describe('4: hasCorroboratedModernSaasLead XFF classification accuracy', () => {
    test('does not classify missing_rate_limit_vs_siblings as xff_ratelimit_bypass, and matches explicit and LLM-authored XFF leads', () => {
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, anomalyKind: 'missing_rate_limit_vs_siblings', summary: 'Route has no rate limit compared to sibling endpoints' }),
        null,
        'missing_rate_limit_vs_siblings must NOT be classified as xff_ratelimit_bypass',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, sinkKind: 'rate_limit', anomalyKind: 'missing_rate_limit_vs_siblings' }),
        null,
        'missing_rate_limit_vs_siblings exclusion must hold even if sinkKind mentions rate_limit',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, summary: 'Missing rate limit on login route' }),
        null,
        'plain missing rate limit prose without XFF/trust-proxy cue must return null',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, summary: 'Trust proxy misconfiguration alters access log IP' }),
        null,
        'trust proxy prose without rate-limit cue must return null',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, anomalyKind: 'trust_proxy_rate_limit_bypass' }),
        'xff_ratelimit_bypass',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({ origin: ORIGIN_A, verificationHint: { requiredHeaders: ['X-Forwarded-For'] } }),
        'xff_ratelimit_bypass',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({
          origin: ORIGIN_A,
          title: 'IP rate-limit reset via X-Forwarded-For header',
          detail: 'Middleware reads req.ip with trust proxy enabled so rotating forwarded IP resets the 429 bucket.',
        }),
        'xff_ratelimit_bypass',
      )
      assert.equal(
        hasCorroboratedModernSaasLead({
          origin: ORIGIN_B,
          summary: 'Rate limiter trust proxy issue',
          evidence: 'app.set("trust proxy", true) combined with express-rate-limit default keyGenerator',
        }),
        'xff_ratelimit_bypass',
      )
    })
  })

  describe('5: executeVerifyChain fast-rejects non-2xx terminal exchanges before compiling or invoking verifier', () => {
    test('checkVerifyChainTerminalStatus rejects 4xx/5xx terminals and suggests latest same-route 2xx sibling when present', () => {
      const exchanges = [
        { exchangeId: 'ex_1', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 401 },
        { exchangeId: 'ex_2', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 400 },
        { exchangeId: 'ex_3', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 200 },
        { exchangeId: 'ex_4', origin: ORIGIN_A, method: 'POST', path: '/api/other', status: 500 },
      ]
      const r401 = checkVerifyChainTerminalStatus(exchanges, 'ex_1')
      assert.ok(r401 !== null)
      assert.equal(r401.status, 401)
      assert.equal(r401.sibling2xxExchangeId, 'ex_3')
      assert.ok(r401.hint.includes('ex_3'))

      const r500 = checkVerifyChainTerminalStatus(exchanges, 'ex_4')
      assert.ok(r500 !== null)
      assert.equal(r500.status, 500)
      assert.equal(r500.sibling2xxExchangeId, undefined)
      assert.ok(r500.hint.includes('hmac_sign'))

      assert.equal(checkVerifyChainTerminalStatus(exchanges, 'ex_3'), null, '2xx terminal must pass gate')
      assert.equal(checkVerifyChainTerminalStatus(exchanges, undefined), null, 'omitted terminalExchangeId passes to compiler')
    })

    test('live verify_chain rejects 400 and 401 cited terminal exchanges with TERMINAL_NOT_SUCCEEDING and zero verifier calls', async () => {
      let verifierCalls = 0
      const verifyResults: Array<{ ok?: boolean; errorCode?: string; compiled?: boolean; verified?: boolean; status?: number }> = []
      let ex400 = ''
      let ex401 = ''
      await withLocalLab(() => runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_verify_gate_non2xx',
        allowedOrigins: [ORIGIN_A],
        routes: [makeRoute(ORIGIN_A, 'POST', '/api/webhook/events'), makeRoute(ORIGIN_A, 'POST', '/api/webhook/retry')],
        principals: [ANON],
        maxAssets: 1,
        maxTurnsPerBranch: 8,
        assetConcurrency: 1,
        transport: async req => {
          if (req.path === '/api/webhook/events') return { status: 401, exchangeId: 'w_401', bodyText: '{"error":"invalid_signature"}' }
          return { status: 400, exchangeId: 'w_400', bodyText: '{"error":"invalid_payload"}' }
        },
        verifier: async () => {
          verifierCalls += 1
          return { verified: false, reason: 'should_not_run' }
        },
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') {
            const parsed = JSON.parse(last.content) as { exchangeId?: string; status?: number; errorCode?: string; ok?: boolean; compiled?: boolean; verified?: boolean }
            if (req.turn === 2 && parsed.exchangeId) ex401 = parsed.exchangeId
            if (req.turn === 3 && parsed.exchangeId) ex400 = parsed.exchangeId
            if (req.turn === 4 || req.turn === 5) verifyResults.push(parsed)
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/webhook/events', body: '{}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/webhook/retry', body: '{}' }]
          if (req.turn === 3) return [{ tool: 'verify_chain', terminalExchangeId: ex401 }]
          if (req.turn === 4) return [{ tool: 'verify_chain', terminalExchangeId: ex400 }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      }))
      assert.equal(verifierCalls, 0, 'verifier must never be invoked for non-2xx terminal exchanges')
      assert.equal(verifyResults.length, 2)
      assert.equal(verifyResults[0]?.ok, false)
      assert.equal(verifyResults[0]?.errorCode, 'TERMINAL_NOT_SUCCEEDING')
      assert.equal(verifyResults[0]?.compiled, false)
      assert.equal(verifyResults[0]?.verified, false)
      assert.equal(verifyResults[0]?.status, 401)
      assert.equal(verifyResults[1]?.ok, false)
      assert.equal(verifyResults[1]?.errorCode, 'TERMINAL_NOT_SUCCEEDING')
      assert.equal(verifyResults[1]?.compiled, false)
      assert.equal(verifyResults[1]?.verified, false)
      assert.equal(verifyResults[1]?.status, 400)
    })
  })
})
