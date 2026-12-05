/**
 * Causal auto-compiler, trace compiler, and `verify_chain` contract suite.
 *
 * Consolidates former per-ticket v9 files (corroborated SCA fixed-version selection, Next.js Server Action semantic
 * controls + live response capture, per-origin verify FIFO queue, anon synthetic sentinel compilation, signed-URL
 * handler binding, two-persona IDOR compilation, verify_chain persona allowlist scoping). Each former file lives in
 * its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { readRunMetadata, resolveApprovedOrigins } from '../scripts/v9-replay-dogfood-trajectories.ts'
import { httpChainReplaySpecSchema } from '../src/replay-spec.ts'
import {
  isAnonSentinelOnlyRequest,
  keepReplayHeader as coreKeepReplayHeader,
} from '../src/server/core/auth/replay-sentinel-header.ts'
import { evaluateScaCorroboratedCve } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { redactHeaders } from '../src/server/redact.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant } from '../src/server/engine/asset-triage.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/engine/broker-policy.ts'
import { isOwnerSetupHop, ownerSetupExchangeIds } from '../src/server/engine/causal-autocompiler-emit.ts'
import { compileCausalReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import type { BrokerExchangeRecord, CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { resolveSignedUrlHandlerFromRepo, selectScaFixedVersion } from '../src/server/engine/corroborated-verify.ts'
import { runOption7V9Engine } from '../src/server/engine/index.ts'
import type { InvestigatorAction } from '../src/server/engine/index.ts'
import { compileV9TraceScript, vulnClassForInvariant } from '../src/server/engine/live-adapters.ts'
import { interleaveFairShare } from '../src/server/engine/multirepo-layout.ts'
import type {
  EngineHttpResponse,
  Option7TurnDriver,
  Option7Verifier,
  Option7VerifyRequest,
} from '../src/server/engine/option7-coordinator.ts'
import { matchHostExchangeIds } from '../src/server/engine/option7-helpers.ts'
import {
  extractNextActionResponseCapture,
  MAX_NEXT_ACTION_RESPONSE_BODY_CHARS,
  renderVerifyCorroboratedReminder,
} from '../src/server/engine/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION, keepReplayHeader } from '../src/server/engine/replay-header-policy.ts'
import {
  DEFAULT_ORIGIN_QUEUE_KEY,
  OriginFifoQueue,
  serializeVerifierByOrigin,
  verifyDraftOriginKeys,
} from '../src/server/engine/verify-origin-queue.ts'
import {
  scopeV9ScriptPersonas,
  scopeV9TraceInputs,
  V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST,
  V9_PERSONA_STRIPPED_ORIGIN_SCOPE,
  v9PersonaOriginScopesFromGrant,
} from '../src/server/engine/verify-persona-scope.ts'
import { parseCodeGuidedFields, promoteDeterministicHypotheses } from '../src/server/engine/whitebox-app-auditor.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { extractHypothesesFromActions } from '../src/server/engine/whitebox-plan-json.ts'
import { planWhiteBoxHypothesesDetailed } from '../src/server/engine/whitebox-planner.ts'
import { withEnv } from './helpers/with-env.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

// Consolidated from tests/v9-corroborated-sca-fixed-version.test.ts.
describe('corroborated SCA multi-branch fixed-version selection', () => {
  /**
   * Multi-branch SCA `fixedVersion` normalization (Cycle 16: 11 valid SCA leads rejected with
   * `sca_invalid_fixed_semver` because Trivy emitted one fix per release line, comma-separated).
   *
   * `selectScaFixedVersion` is a pure host-side helper: it picks the fix for the installed release line
   * and hands the confirmation kernel a single version; the kernel still runs every strict check.
   */

  test('multi-branch fixedVersion picks the installed release line', () => {
    assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '15.3.1'), '15.5.18')
    assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '16.0.0'), '16.2.6')
    assert.equal(selectScaFixedVersion('16.2.6,15.5.18', '15.3.1'), '15.5.18', 'order and spacing do not matter')
    assert.equal(selectScaFixedVersion('3.90.0, 4.0.0-canary.34', '3.80.2'), '3.90.0')
    assert.equal(selectScaFixedVersion('3.90.0, 4.0.0-canary.34', '4.0.0-canary.10'), '4.0.0-canary.34')
  })

  test('multi-branch fixedVersion prefers the lowest stable fix above the installed version', () => {
    assert.equal(selectScaFixedVersion('15.1.8, 15.2.3, 16.0.1', '15.2.0'), '15.2.3', 'skips same-major fixes below installed')
    assert.equal(selectScaFixedVersion('15.3.0-rc.1, 15.3.1', '15.2.0'), '15.3.1', 'stable installed prefers a stable fix')
    assert.equal(selectScaFixedVersion('0.4.2, 0.5.1', '0.5.0'), '0.5.1', '0.x keeps the same minor line')
    // Already patched on its line: the highest same-line fix lets the kernel report `already_patched`.
    assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '15.6.0'), '15.5.18')
    // No matching line: lowest fix above installed; the kernel's branch-mismatch rule still fails closed.
    assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', '14.2.0'), '15.5.18')
  })

  test('single or unparseable fixedVersion values pass through unchanged (kernel fails closed)', () => {
    assert.equal(selectScaFixedVersion('15.5.18', '15.3.1'), '15.5.18')
    assert.equal(selectScaFixedVersion('not-a-version', '15.3.1'), 'not-a-version')
    assert.equal(selectScaFixedVersion('not-a-version, also-bad', '15.3.1'), 'not-a-version, also-bad')
    assert.equal(selectScaFixedVersion('15.5.18, 16.2.6', 'garbage'), '15.5.18, 16.2.6', 'unparseable installed version is left to the kernel')
    assert.equal(selectScaFixedVersion(null, '1.0.0'), null)
    assert.equal(selectScaFixedVersion(undefined, '1.0.0'), null)
  })

  function layerOneVerdict(fixedVersion: string, installedVersion: string) {
    // Layer 1 (lockfile) only: config is deliberately unconfirmed so a passing Layer 1 stops at Layer 2.
    return evaluateScaCorroboratedCve({
      lockfile: {
        advisoryId: 'CVE-2025-00001', packageName: 'next', installedVersion, fixedVersion,
        vulnerableRange: null, lockfilePath: 'package-lock.json', isDevOnly: false,
      },
      config: { configStatus: 'plausible_only' },
      exchange: {},
      negativeControl: {},
    } as unknown as Parameters<typeof evaluateScaCorroboratedCve>[0])
  }

  test('normalized multi-branch fixes clear the kernel lockfile layer; raw lists and junk do not', () => {
    assert.equal(layerOneVerdict('15.5.18, 16.2.6', '15.3.1').rejectedBy, 'sca_invalid_fixed_semver', 'raw list is not strict SemVer')
    for (const [fixed, installed] of [['15.5.18, 16.2.6', '15.3.1'], ['3.90.0, 4.0.0-canary.34', '3.80.2']] as const) {
      const verdict = layerOneVerdict(selectScaFixedVersion(fixed, installed)!, installed)
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, 'sca_config_not_confirmed', `${fixed} @ ${installed} passes Layer 1`)
    }
    assert.equal(layerOneVerdict(selectScaFixedVersion('not-a-version', '15.3.1')!, '15.3.1').rejectedBy, 'sca_invalid_fixed_semver')
  })
})

// Consolidated from tests/v9-ca-w3-nextjs-autocompiler-and-replay.test.ts.
describe('causal auto-compiler Next.js semantic controls and run metadata', () => {
  /**
   * CA-W3-A — fast hermetic guards for two non-kernel wiring seams:
   *   1. (Gap 1) the causal auto-compiler pairs a bound Next.js Server Action semantic denial (`auth_redirect` /
   *      `rsc_auth_denial`, classified by `core/http/next-flight.ts`) as the observed control when it carries the EXACT
   *      same `Next-Action` selector + request body as a `'success'` terminal — and fails closed on a mismatched selector,
   *      a non-auth redirect, a diverging body, or a non-success terminal (K1/K2 parity with the confirmation kernel).
   *   2. `readRunMetadata` resolves candidate UUIDs stored in `runs.approved` via `runs.candidates[].id`, with fallback to
   *      the latest `scope.approved` event origins, so `--mode diagnose|replay` work without `--origins`.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  describe('CA-W3 Gap 1: Next.js Server Action controls pair in the causal auto-compiler', () => {
    const ORIGIN = 'https://app.example.test'
    const PATH = '/workspace/settings'
    const ACTION_A = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    const ACTION_B = '40bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    const FLIGHT = { 'content-type': 'text/x-component; charset=utf-8' }
    const ENVELOPE = '0:{"a":"$@1","f":"","b":"build-1"}'
    const REQ_BODY = '[{"projectId":"prj_7c21"}]'
    const req = (action: string): Record<string, string> => ({ 'Next-Action': action, 'Content-Type': 'text/plain;charset=UTF-8', Accept: 'text/x-component' })
    const terminal = (over: Partial<BrokerExchangeRecord> = {}): BrokerExchangeRecord => ({
      exchangeId: 'ex_term', seq: 10, origin: ORIGIN, method: 'POST', path: PATH, status: 200, personaId: 'user-a',
      headers: req(ACTION_A), body: REQ_BODY, responseHeaders: FLIGHT, responseBody: `${ENVELOPE}\n1:{"ok":true,"projectId":"prj_7c21"}\n`, ...over,
    })
    const control = (over: Partial<BrokerExchangeRecord>): BrokerExchangeRecord => ({
      exchangeId: 'ex_ctrl', seq: 5, origin: ORIGIN, method: 'POST', path: PATH, status: 200, headers: req(ACTION_A), body: REQ_BODY, ...over,
    })
    const compile = (ctrl: BrokerExchangeRecord, term: BrokerExchangeRecord = terminal()) =>
      compileCausalReplayDraft({ brokerExchanges: [ctrl, term], capabilityNodes: [], terminalExchangeId: term.exchangeId })

    const redirectCtrl = (target: string, action = ACTION_A) => control({ status: 303, headers: req(action), responseHeaders: { 'x-action-redirect': `${target};push` }, responseBody: '' })
    const denialCtrl = (over: Partial<BrokerExchangeRecord> = {}) =>
      control({ responseHeaders: FLIGHT, responseBody: `${ENVELOPE}\n1:{"error":"Unauthorized"}\n`, ...over })

    test('same-Next-Action 303 X-Action-Redirect to a sign-in page pairs as an observed auth_redirect control', () => {
      const draft = compile(redirectCtrl('/sign-in'))
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.exchangeId, 'ex_ctrl')
      assert.equal(draft.control.nextActionDenial, 'auth_redirect')
      assert.equal(draft.control.observedStatus, 303)
      assert.deepEqual(draft.control.expectedStatus, [303])
      assert.equal(draft.control.request.headers?.['Next-Action'], ACTION_A, 'the bound selector is preserved on the replayed control')
    })

    test('same-Next-Action 200 text/x-component Unauthorized payload pairs as an observed rsc_auth_denial control', () => {
      const draft = compile(denialCtrl())
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.exchangeId, 'ex_ctrl')
      assert.equal(draft.control.nextActionDenial, 'rsc_auth_denial')
      assert.deepEqual(draft.control.expectedStatus, [200])
    })

    test('mismatched Next-Action selectors never pair (semantic denial OR literal 401)', () => {
      for (const ctrl of [redirectCtrl('/sign-in', ACTION_B), denialCtrl({ headers: req(ACTION_B) }), control({ status: 401, headers: req(ACTION_B) }), denialCtrl({ headers: { 'Content-Type': 'text/plain' } })]) {
        const draft = compile(ctrl)
        assert.equal(draft.control.source, 'synthesized', JSON.stringify(ctrl.headers))
        assert.equal(draft.control.nextActionDenial, undefined)
      }
    })

    test('non-auth redirects, diverging request bodies, and non-success terminals fail closed', () => {
      for (const target of ['/workspace', '/products/sso', '//evil.example.test/login', 'https://other.example.test/login']) {
        assert.equal(compile(redirectCtrl(target)).control.source, 'synthesized', target)
      }
      assert.equal(compile(denialCtrl({ body: '[{"projectId":"prj_other"}]' })).control.source, 'synthesized', 'diverging body')
      assert.equal(compile(denialCtrl({ responseBody: `${ENVELOPE}\n1:{"error":"Validation failed"}\n` })).control.source, 'synthesized', 'generic error is not an auth denial')
      const failingTerminal = terminal({ responseBody: `${ENVELOPE}\n1:{"error":"Unauthorized"}\n` })
      assert.equal(compile(denialCtrl(), failingTerminal).control.source, 'synthesized', 'terminal must classify success')
      const noFlightTerminal = terminal({ responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"ok":true}' })
      assert.equal(compile(redirectCtrl('/sign-in'), noFlightTerminal).control.source, 'synthesized', 'non-Flight terminal')
    })

    test('same-Next-Action literal 401 control still pairs with literal expected statuses', () => {
      const draft = compile(control({ status: 401 }))
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.nextActionDenial, undefined)
      assert.deepEqual(draft.control.expectedStatus, [401, 403, 404])
    })
  })

  describe('CA-W3 readRunMetadata: candidate UUIDs in runs.approved resolve to origins', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ca-w3-'))
    after(() => rmSync(dir, { recursive: true, force: true }))
    const UUID_A = '7d0c1f8e-1111-4a2b-9c3d-000000000001', UUID_B = '7d0c1f8e-2222-4a2b-9c3d-000000000002', UUID_GONE = '7d0c1f8e-3333-4a2b-9c3d-000000000003'
    const A = 'https://portal.example.test', B = 'https://api.example.test:8443', DIRECT = 'http://direct.example.test', EVENT_ONLY = 'https://late.example.test'

    function buildDb(path: string, approved: unknown[], candidates: unknown[], scopeEvents: unknown[] = []): void {
      const db = new DatabaseSync(path)
      db.exec(`
      CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, phase TEXT, source_mode TEXT, candidates TEXT NOT NULL, approved TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT, created_at INTEGER);
    `)
      db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?)').run('run-1', 'completed', 'complete', 'public', JSON.stringify(candidates), JSON.stringify(approved), 1)
      const ev = db.prepare('INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)')
      scopeEvents.forEach((d, i) => ev.run('run-1', 'scope.approved', 'scope revision', JSON.stringify(d), i))
      db.close()
    }

    test('UUID entries resolve via runs.candidates; direct URL entries are kept', () => {
      const path = join(dir, 'uuid.sqlite')
      buildDb(path, [UUID_A, UUID_B, DIRECT], [{ id: UUID_A, origin: `${A}/`, kind: 'web' }, { id: UUID_B, origin: B }, { id: 'x', origin: 'https://unapproved.example.test' }])
      assert.deepEqual(readRunMetadata(path).approvedOrigins, [A, B, DIRECT])
    })

    test('unresolvable UUIDs fall back to the latest scope.approved event origins', () => {
      const path = join(dir, 'fallback.sqlite')
      buildDb(path, [UUID_A, UUID_GONE], [{ id: UUID_A, origin: A }], [{ approved: ['https://stale.example.test'] }, { approved: [A, EVENT_ONLY] }])
      assert.deepEqual(readRunMetadata(path).approvedOrigins, [A, EVENT_ONLY])
    })

    test('resolveApprovedOrigins tolerates malformed input and never emits non-origin values', () => {
      assert.deepEqual(resolveApprovedOrigins('not json', '[]'), [])
      assert.deepEqual(resolveApprovedOrigins(JSON.stringify([UUID_A, 42, null, 'mailto:qa@example.test']), JSON.stringify([{ id: UUID_A, origin: 'ftp://files.example.test' }, 'junk'])), [])
      assert.deepEqual(resolveApprovedOrigins(JSON.stringify([UUID_A]), JSON.stringify([{ id: UUID_A, origin: A }]), JSON.stringify({ approved: [EVENT_ONLY] })), [A], 'event fallback only when something is unresolved')
    })
  })
})

// Consolidated from tests/v9-ca-w3b-nextjs-live-capture.test.ts.
describe('Next.js Server Action live response capture', () => {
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
      let owner: string | undefined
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
        turnDriver: pinToWaveAsset(async req => { // full-duplex hunters (Lead Market default) never replay the investigator script
          if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) return [{ tool: 'complete', summary: 'w2' }]
          // The anon-control -> member-terminal -> verify_chain script belongs to ONE branch: Lead Market hunters and
          // Frontier tail-drained branches would otherwise replay it concurrently and interleave their wire traffic.
          if ((owner ??= req.branchId) !== req.branchId) return [{ tool: 'complete', summary: 'scripted branch only' }]
          return actionsByTurn[req.turn] ?? [{ tool: 'complete', summary: 'done' }]
        }),
      })
      assert.ok(drafts.length >= 1, 'verify_chain must reach the verifier with a compiled draft')
      const draft = drafts[0]!
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.nextActionDenial, 'auth_redirect')
      assert.deepEqual(controlStep(draft)?.expectedStatus, [303])
    })
  })
})

// Consolidated from tests/v9-verify-origin-queue.test.ts.
describe('verify_chain per-origin FIFO queue', () => {
  /**
   * v9 `verify_chain` per-origin FIFO queue (Cycle 4 dogfood: 2/8 verify runs hit the broker's per-origin
   * synchronized-burst lock because two concurrent v9 workers verified against the same origin).
   *   1. Same-origin verifies serialize strictly (never overlap in flight), FIFO.
   *   2. Different-origin verifies run in parallel.
   *   3. Multi-origin chains (A,B) and (B,A) acquire in sorted order and never deadlock.
   *   4. Rejection or abort releases the queue for the next waiter; an aborted waiter never runs.
   */

  const draftFor = (origins: readonly string[]): CompiledReplayDraft => ({
    hops: origins.map((origin, i) => ({ hopId: `h${i}`, exchangeId: `ex${i}`, seq: i, origin, method: 'GET', path: '/x', status: 200, consumedCapabilities: [], mintedCapabilities: [], derivations: [] })),
    terminal: { origin: origins[origins.length - 1] ?? '', readbacks: {} },
    control: { request: { origin: origins[0] ?? '' } },
  } as unknown as CompiledReplayDraft)

  const requestFor = (origins: readonly string[]): Option7VerifyRequest => ({ draft: draftFor(origins) } as unknown as Option7VerifyRequest)

  const tick = (ms = 5): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

  /** Fake verifier that records in-flight overlap per origin and global ordering. */
  function recordingVerifier(opts: { holdMs?: number; failOn?: string } = {}) {
    const inFlight = new Map<string, number>()
    const overlaps: string[] = []
    const order: string[] = []
    let maxConcurrent = 0, concurrent = 0
    const verifier: Option7Verifier = async ({ draft }) => {
      const origins = verifyDraftOriginKeys(draft)
      const tag = origins.join('|')
      order.push(`start:${tag}`)
      concurrent += 1; maxConcurrent = Math.max(maxConcurrent, concurrent)
      for (const o of origins) { const n = (inFlight.get(o) ?? 0) + 1; inFlight.set(o, n); if (n > 1) overlaps.push(o) }
      try {
        await tick(opts.holdMs ?? 20)
        if (opts.failOn !== undefined && origins.includes(opts.failOn)) throw new Error('BrokerDenied: simulated failure')
        return { verified: false, reason: 'fake' }
      } finally {
        for (const o of origins) inFlight.set(o, (inFlight.get(o) ?? 1) - 1)
        concurrent -= 1
        order.push(`end:${tag}`)
      }
    }
    return { verifier, overlaps, order, get maxConcurrent() { return maxConcurrent } }
  }

  test('origin keys: normalized, sorted, unique, with __default__ fallback', () => {
    assert.deepEqual(verifyDraftOriginKeys(draftFor(['HTTP://B.example:8080/a', 'http://a.example/x', 'http://b.example:8080'])), ['http://a.example', 'http://b.example:8080'])
    assert.deepEqual(verifyDraftOriginKeys(draftFor(['not a url', ''])), [DEFAULT_ORIGIN_QUEUE_KEY])
  })

  test('same-origin verify_chain calls serialize strictly in FIFO order', async () => {
    const queue = new OriginFifoQueue()
    const rec = recordingVerifier()
    const wrapped = serializeVerifierByOrigin(rec.verifier, { queue })
    await Promise.all([1, 2, 3].map(() => wrapped(requestFor(['http://a.example']))))
    assert.deepEqual(rec.overlaps, [])
    assert.equal(rec.maxConcurrent, 1)
    assert.deepEqual(rec.order, ['start:http://a.example', 'end:http://a.example', 'start:http://a.example', 'end:http://a.example', 'start:http://a.example', 'end:http://a.example'])
    assert.equal(queue.heldCount, 0)
  })

  test('different-origin verify_chain calls run in parallel', async () => {
    const queue = new OriginFifoQueue()
    const rec = recordingVerifier({ holdMs: 40 })
    const queued: string[][] = []
    const wrapped = serializeVerifierByOrigin(rec.verifier, { queue, onQueued: d => queued.push([...d.origins]) })
    await Promise.all([wrapped(requestFor(['http://a.example'])), wrapped(requestFor(['http://b.example']))])
    assert.equal(rec.maxConcurrent, 2)
    assert.deepEqual(rec.overlaps, [])
    assert.deepEqual(queued, [], 'non-overlapping origins must not report queueing')
  })

  test('multi-origin chains (A,B) and (B,A) acquire in sorted order without deadlock', async () => {
    const queue = new OriginFifoQueue()
    const rec = recordingVerifier({ holdMs: 10 })
    const queued: string[][] = []
    const wrapped = serializeVerifierByOrigin(rec.verifier, { queue, onQueued: d => queued.push([...d.origins]) })
    const calls: Promise<unknown>[] = []
    for (let i = 0; i < 6; i += 1) {
      calls.push(wrapped(requestFor(['http://a.example', 'http://b.example'])))
      calls.push(wrapped(requestFor(['http://b.example', 'http://a.example'])))
    }
    const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error('deadlock: multi-origin verifies never drained')), 2_000))
    await Promise.race([Promise.all(calls), timeout])
    assert.deepEqual(rec.overlaps, [])
    assert.equal(rec.maxConcurrent, 1)
    assert.equal(queued.length, 11)
    assert.equal(queue.heldCount, 0)
  })

  test('a rejected verify releases the queue for the next waiter', async () => {
    const queue = new OriginFifoQueue()
    const rec = recordingVerifier({ failOn: 'http://a.example' })
    const wrapped = serializeVerifierByOrigin(rec.verifier, { queue })
    const results = await Promise.allSettled([wrapped(requestFor(['http://a.example'])), wrapped(requestFor(['http://a.example']))])
    assert.equal(results[0]!.status, 'rejected')
    assert.equal(results[1]!.status, 'rejected')
    assert.equal(rec.order.length, 4, 'second waiter must still run after the first rejected')
    assert.deepEqual(rec.overlaps, [])
    assert.equal(queue.heldCount, 0)
  })

  test('an aborted waiter leaves the queue without running and does not block later waiters', async () => {
    const queue = new OriginFifoQueue()
    const rec = recordingVerifier({ holdMs: 30 })
    const controller = new AbortController()
    const plain = serializeVerifierByOrigin(rec.verifier, { queue })
    const abortable = serializeVerifierByOrigin(rec.verifier, { queue, signal: controller.signal })
    // first holds b; the abortable (a,b) chain grabs a then waits on b; third waits on a behind it.
    const first = plain(requestFor(['http://b.example']))
    const aborted = abortable(requestFor(['http://a.example', 'http://b.example']))
    const third = plain(requestFor(['http://a.example']))
    await tick(5)
    controller.abort(new Error('run canceled'))
    await assert.rejects(aborted, /run canceled/)
    await Promise.all([first, third])
    assert.equal(rec.order.length, 4, 'aborted waiter must never reach the verifier')
    assert.ok(!rec.order.some(e => e.includes('http://a.example|http://b.example')))
    assert.deepEqual(rec.order.filter(e => e.startsWith('start:')), ['start:http://b.example', 'start:http://a.example'])
    assert.equal(queue.heldCount, 0, 'aborted multi-origin waiter must release the key it already held (a)')
    await assert.rejects(abortable(requestFor(['http://c.example'])), /run canceled/, 'already-aborted signal fails fast')
  })

  test('abort while the held verifier is running releases the lock via finally', async () => {
    const queue = new OriginFifoQueue()
    const controller = new AbortController()
    const slow: Option7Verifier = () => new Promise((_, reject) => controller.signal.addEventListener('abort', () => reject(new Error('timeout')), { once: true }))
    const wrapped = serializeVerifierByOrigin(slow, { queue, signal: controller.signal })
    const pending = wrapped(requestFor(['http://a.example']))
    await tick(2)
    assert.equal(queue.heldCount, 1)
    controller.abort()
    await assert.rejects(pending, /timeout/)
    assert.equal(queue.heldCount, 0)
  })
})

// Consolidated from tests/v9-c14-autocompiler-sentinel-and-corrob-ux.test.ts.
describe('auto-compiler anon sentinel, signed-URL handler resolution, and corroborated recipes', () => {
  /**
   * C14-A — fast hermetic guards for three generic non-kernel fixes:
   *   1. causal auto-compiler keeps ONLY the exact anon synthetic invalid-Bearer sentinel in compiled `kovo_verify` replays
   *      (header-presence differential compiles as a clean 1-hop anon control-vs-variant), while every real credential is stripped;
   *   2. `resolveSignedUrlHandlerFromRepo` tolerates multi-repo `<org>/<repo>/<file>` layouts and anonymous route-handler symbols
   *      while staying jailed, unique, and bound to the live `(method, path)`;
   *   3. `verify_corroborated` recipes render ONLY for matching modern-SaaS leads.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  const ORIGIN = 'https://app.example.com'
  const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

  function sentinelRun(terminal: Partial<BrokerExchangeRecord>): BrokerExchangeRecord[] {
    return [
      // Unrelated earlier same-collection mutation: must NOT be pulled in as a stateful prerequisite of a sentinel-only differential.
      { exchangeId: 'ex_setup', seq: 1, origin: ORIGIN, method: 'POST', path: '/api/reports', status: 201, personaId: 'alice', body: { title: 'x' } },
      { exchangeId: 'ex_control', seq: 2, origin: ORIGIN, method: 'GET', path: '/api/reports/summary', status: 401, personaId: 'anon' },
      { exchangeId: 'ex_variant', seq: 3, origin: ORIGIN, method: 'GET', path: '/api/reports/summary', status: 200, personaId: 'anon', ...terminal },
    ]
  }
  const compile = (exchanges: BrokerExchangeRecord[]) =>
    compileCausalReplayDraft({ brokerExchanges: exchanges, capabilityNodes: [], terminalExchangeId: 'ex_variant', basePersonaId: 'alice' })

  describe('C14-A 1: compiled replay keeps only the exact anon synthetic sentinel', () => {
    test('header policy is strict: exact sentinel on anon only', () => {
      assert.equal(CANONICAL_SYNTHETIC_SENTINEL_AUTHORIZATION, SENTINEL)
      for (const persona of [undefined, 'anon', 'anonymous', ' ANON ']) {
        assert.equal(keepReplayHeader('Authorization', SENTINEL, persona), true)
        assert.equal(keepReplayHeader('authorization', `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}`, persona), true)
      }
      const stripped: Array<[string, string, string | undefined]> = [
        ['Authorization', SENTINEL, 'alice'],
        ['Authorization', SENTINEL, 'guest_admin'],
        ['Authorization', `${SENTINEL}-extra`, 'anon'],
        ['Authorization', ` ${SENTINEL}`, 'anon'],
        ['Authorization', `${SENTINEL} `, 'anon'],
        ['Authorization', `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`, 'anon'],
        ['Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl', 'anon'],
        ['Authorization', SYNTHETIC_INVALID_BEARER_SENTINEL, 'anon'],
        ['Proxy-Authorization', SENTINEL, 'anon'],
        ['Cookie', 'sid=abcdef0123456789', 'anon'],
      ]
      for (const [name, value, persona] of stripped) assert.equal(keepReplayHeader(name, value, persona), false, `${name}=${value} as ${persona}`)
      assert.equal(keepReplayHeader('X-Request-Id', 'r1', 'alice'), true)
    })

    test('anon sentinel variant compiles as a clean 1-hop header-presence differential', () => {
      const draft = compile(sentinelRun({ headers: { Authorization: SENTINEL, Accept: 'application/json' } }))
      assert.equal(draft.hops.length, 1, 'sentinel-only terminal must not pull stateful prerequisites')
      assert.equal(draft.control.source, 'observed')
      assert.equal(draft.control.exchangeId, 'ex_control')
      assert.equal(Object.keys(draft.control.request.headers ?? {}).some(n => /^authorization$/i.test(n)), false, 'control is the no-header anon arm')
      // The executable kovo_verify replay transmits the exact sentinel on the variant with NO persona handle (broker anon rule).
      const snippet = draft.kovoVerifySnippet
      assert.ok(snippet.includes(`"Authorization": "${SENTINEL}"`), snippet)
      const variantLine = snippet.split('\n').find(l => l.includes('Authorization'))!
      assert.equal(/\bas: /.test(variantLine), false, variantLine)
      assert.equal(snippet.split('\n').filter(l => l.includes(SYNTHETIC_INVALID_BEARER_SENTINEL)).length, 1, 'sentinel appears only on the variant')
      // The declarative http_chain spec never embeds a literal Authorization (schema invariant) and stays schema-valid.
      assert.equal(JSON.stringify(draft.replaySpec).includes(SYNTHETIC_INVALID_BEARER_SENTINEL), false)
      assert.equal(httpChainReplaySpecSchema.safeParse(draft.replaySpec).success, true)
    })

    test('control never reuses a sentinel-bearing denial; a synthesized control drops the sentinel', () => {
      const exchanges = sentinelRun({ headers: { Authorization: SENTINEL } })
      exchanges[1] = { ...exchanges[1]!, headers: { Authorization: SENTINEL } }
      const draft = compile(exchanges)
      assert.equal(draft.control.source, 'synthesized')
      assert.equal(Object.keys(draft.control.request.headers ?? {}).some(n => /^authorization$/i.test(n)), false)
      assert.equal(draft.kovoVerifySnippet.split('\n').filter(l => l.includes(SYNTHETIC_INVALID_BEARER_SENTINEL)).length, 1)
    })

    test('real credentials, near-miss sentinels, and sentinel on persona hops are stripped', () => {
      const cases: Array<Partial<BrokerExchangeRecord>> = [
        { headers: { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl' } },
        { headers: { Authorization: `${SENTINEL}-extra` } },
        { headers: { Authorization: SENTINEL }, personaId: 'alice' },
        { headers: { Cookie: 'sid=abcdef0123456789', 'Proxy-Authorization': SENTINEL } },
      ]
      for (const terminal of cases) {
        const draft = compile(sentinelRun(terminal))
        const text = `${draft.kovoVerifySnippet}\n${JSON.stringify(draft.replaySpec)}\n${JSON.stringify(draft.hops)}\n${JSON.stringify(draft.control)}`
        assert.equal(/authorization|cookie/i.test(draft.kovoVerifySnippet.replace(/capability|target: 'bearer'/g, '')), false, draft.kovoVerifySnippet)
        for (const secret of ['eyJhbGci', 'kovo-invalid-probe', 'sid=']) assert.equal(text.includes(secret), false, `${secret} leaked for ${JSON.stringify(terminal)}`)
        assert.ok(draft.diagnostics.droppedCredentialHeaders.some(d => d.startsWith('ex_variant:')))
      }
    })
  })

  describe('C14-A 2: tolerant jailed signed-URL handler resolution', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c14a-'))
    const outside = mkdtempSync(join(tmpdir(), 'kovo-c14a-out-'))
    after(() => { rmSync(root, { recursive: true, force: true }); rmSync(outside, { recursive: true, force: true }) })
    const handlerSrc = [
      "const express = require('express')",
      "const { Storage } = require('@google-cloud/storage')",
      'const app = express()',
      'const storage = new Storage()',
      "app.post('/mint-upload-url', async (req, res) => {",
      "  const [url] = await storage.bucket('tenant-uploads').file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000 })",
      '  res.json({ url })',
      '})',
      "app.post('/mint-avatar-url', async (req, res) => {",
      "  const [url] = await storage.bucket('avatar-bucket').file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000, extensionHeaders: { 'x-goog-content-length-range': '0,1048576' } })",
      '  res.json({ url })',
      '})',
      "app.get('/healthz', (req, res) => res.send('ok'))",
    ].join('\n')
    mkdirSync(join(root, 'example-org', 'upload-svc'), { recursive: true })
    writeFileSync(join(root, 'example-org', 'upload-svc', 'index.js'), handlerSrc)
    mkdirSync(join(root, 'example-org', 'billing-svc', 'src'), { recursive: true })
    writeFileSync(join(root, 'example-org', 'billing-svc', 'src', 'server.js'), "app.get('/invoices', (req, res) => res.json([]))\n")
    mkdirSync(join(root, 'example-org', 'billing-svc', 'lib'), { recursive: true })
    writeFileSync(join(root, 'example-org', 'billing-svc', 'lib', 'server.js'), "app.get('/invoices', (req, res) => res.json([]))\n")
    mkdirSync(join(outside, 'escape-svc'), { recursive: true })
    writeFileSync(join(outside, 'escape-svc', 'handler.js'), handlerSrc)
    symlinkSync(outside, join(root, 'example-org', 'linked'))

    const resolve = (file: string, sym: string, method = 'POST', path = '/mint-upload-url') => resolveSignedUrlHandlerFromRepo(root, file, sym, method, path)

    test('resolves <repo>/<file> and <file> inside an <org>/<repo>/<file> layout to the canonical file', () => {
      for (const file of ['example-org/upload-svc/index.js', 'upload-svc/index.js', './upload-svc/index.js']) {
        const rec = resolve(file, '/mint-upload-url')
        assert.ok(rec, file)
        assert.equal(rec.handlerFile, 'example-org/upload-svc/index.js')
      }
    })

    test('anonymous route-handler symbols normalize to the unique live-bound route', () => {
      for (const sym of ['mint-upload-url', '/mint-upload-url', 'app.post', 'router.post', 'POST', '', 'app.post("/mint-upload-url")', "app.post('/mint-upload-url', handler)"]) {
        const rec = resolve('upload-svc/index.js', sym)
        assert.ok(rec, `symbol ${JSON.stringify(sym)}`)
        assert.equal(rec.handlerSymbol, '/mint-upload-url')
        assert.deepEqual(rec.allowedBuckets, ['tenant-uploads'], 'buckets come strictly from the matched handler')
        assert.equal(rec.missingSizeBoundInSource, true)
      }
      const mounted = resolveSignedUrlHandlerFromRepo(root, 'upload-svc/index.js', '/api/mint-upload-url', 'POST', '/api/mint-upload-url')
      assert.equal(mounted?.handlerSymbol, '/mint-upload-url')
      const sibling = resolve('upload-svc/index.js', 'app.post', 'POST', '/mint-avatar-url')
      assert.deepEqual(sibling?.allowedBuckets, ['avatar-bucket'])
      assert.equal(sibling?.missingSizeBoundInSource, false)
    })

    test('still rejects wrong routes, wrong methods, traversal, symlink escapes, and ambiguous files', () => {
      assert.equal(resolve('upload-svc/index.js', '/healthz'), null, 'route not bound to the live path')
      assert.equal(resolve('upload-svc/index.js', '/mint-upload-url', 'GET'), null, 'method mismatch')
      assert.equal(resolve('upload-svc/index.js', 'app.get'), null, 'generic verb mismatch')
      assert.equal(resolve('upload-svc/index.js', 'app.post', 'POST', '/unknown-route'), null)
      assert.equal(resolveSignedUrlHandlerFromRepo(root, 'upload-svc/index.js', 'app.post', 'POST'), null, 'generic symbol needs the live path')
      assert.equal(resolve('upload-svc/index.js', 'notDeclaredAnywhere'), null)
      for (const file of ['../upload-svc/index.js', 'example-org/../example-org/upload-svc/index.js', '/etc/passwd', 'upload-svc\\index.js', 'escape-svc/handler.js', 'linked/escape-svc/handler.js']) {
        assert.equal(resolve(file, 'app.post'), null, file)
      }
      assert.equal(resolveSignedUrlHandlerFromRepo(root, 'server.js', 'app.get', 'GET', '/invoices'), null, 'ambiguous across lib/src')
      assert.equal(resolveSignedUrlHandlerFromRepo(root, 'billing-svc/server.js', 'app.get', 'GET', '/invoices'), null, 'non-segment-aligned suffix')
      assert.ok(resolveSignedUrlHandlerFromRepo(root, 'src/server.js', 'app.get', 'GET', '/invoices'), 'unique suffix resolves')
    })
  })

  describe('C14-A 3: verify_corroborated recipes render only for matching leads', () => {
    const asset = {
      assetId: 'asset_1', category: 'identity_access', title: 'Accounts', origins: [ORIGIN], routes: [], principals: [], invariants: [],
      crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
    } as unknown as CrownJewelAsset
    const principals = [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }] as const
    const render = (hyps: CodeGuidedHypothesis[]) => renderAssetOwnerSystemPrompt({ asset, principals: [...principals] as never, allowedOrigins: [ORIGIN], hasSourceTools: true, codeAuditHypotheses: hyps })
    const base = { origin: ORIGIN, category: 'identity_access' } as const

    test('sca_config lead renders exact advisory/package + same-parent sibling 404 negative control', () => {
      const out = render([{ ...base, id: 'h1', summary: 'pkg match', evidenceSource: 'sca_config', method: 'POST', pathTemplate: '/prefix/api/users/forgot-password', file: 'svc/package.json', packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz' }])
      assert.ok(out.includes('POST /prefix/api/users/nonexistent-canary-404'), out)
      assert.ok(out.includes('"kind":"sca_corroborated_cve","advisoryId":"GHSA-xxxx-yyyy-zzzz","packageName":"example-auth-lib"'))
      assert.ok(out.includes('negativeControlExchangeId'))
      assert.ok(out.includes('confirmed ONLY by verify_corroborated'))
    })

    test('signed-URL / unbounded_upload lead renders exact handlerFile + route handlerSymbol', () => {
      const out = render([{ ...base, id: 'h2', summary: 'unbounded signed upload', evidenceSource: 'sibling_diff', anomalyKind: 'unbounded_upload', authCheck: 'missing:content_length_range', method: 'POST', pathTemplate: '/mint-upload-url', file: 'example-org/upload-svc/index.js' }])
      assert.ok(out.includes('"kind":"signed_url_upload_policy","handlerFile":"example-org/upload-svc/index.js","handlerSymbol":"/mint-upload-url"'), out)
      const multer = render([{ ...base, id: 'h2b', summary: 'multer without limits', evidenceSource: 'sibling_diff', anomalyKind: 'unbounded_upload', authCheck: 'missing:upload_limits', method: 'POST', pathTemplate: '/files' }])
      assert.equal(multer.includes('verify_corroborated'), false, 'non-signed-URL upload limits are not a signed_url_upload_policy lead')
    })

    test('rate-limit / XFF lead renders 3 baseline + 2 spoofed TEST-NET + 1 post-spoof control', () => {
      const out = render([{ ...base, id: 'h3', summary: 'trust proxy + IP-keyed limiter', evidenceSource: 'sibling_diff', anomalyKind: 'trust_proxy_rate_limit_bypass', method: 'POST', pathTemplate: '/api/login' }])
      assert.ok(out.includes('3 baseline requests'), out)
      assert.ok(out.includes('X-Forwarded-For: 198.51.100.77'))
      assert.ok(out.includes('1 post-spoof baseline control'))
      assert.ok(out.includes('"kind":"xff_ratelimit_bypass"'))
    })

    test('no corroborated guidance without matching leads', () => {
      const out = render([{ ...base, id: 'h4', summary: 'generic ownership check', evidenceSource: 'llm_audit', method: 'GET', pathTemplate: '/api/notes/:id' }])
      for (const s of ['verify_corroborated', 'nonexistent-canary-404', 'X-Forwarded-For', 'corroborate (REQUIRED)']) assert.equal(out.includes(s), false, s)
      const none = renderAssetOwnerSystemPrompt({ asset, principals: [...principals] as never, allowedOrigins: [ORIGIN] })
      assert.equal(none.includes('verify_corroborated'), false)
    })
  })
})

// Consolidated from tests/v9-c15-trace-sentinel-bucket-var-sca-nudge.test.ts.
describe('trace compiler anon sentinel, bucket bindings, and SCA corroboration nudge', () => {
  /**
   * C15-A — fast hermetic guards for three generic non-kernel fixes:
   *   1. `redactHeaders` + the `verify`-layer trace compiler keep ONLY the exact anon synthetic invalid-Bearer sentinel
   *      (1-hop anon differential compiles with no `as:` override and a clean no-header control), every real credential stripped;
   *   2. `resolveSignedUrlHandlerFromRepo` resolves in-file `const` / env-fallback bucket bindings, strictly handler-scoped;
   *   3. SCA metadata survives parsing/promotion (concrete routes over `{placeholder}` routes) and live hints / the turn-10
   *      nudge mention `verify_corroborated` when the card carries corroborated leads.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  const ORIGIN = 'https://app.example.com'
  const SENTINEL = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
  const REAL_TOKEN = 'Bearer real-secret-token'

  describe('C15-A 1a: redactHeaders keeps only the exact synthetic sentinel', () => {
    test('sentinel preserved verbatim; real, suffixed, cookie, and proxy credentials redacted', () => {
      assert.equal(redactHeaders({ Authorization: SENTINEL }).Authorization, SENTINEL)
      assert.equal(redactHeaders({ authorization: `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}` }).authorization, `bearer\t${SYNTHETIC_INVALID_BEARER_SENTINEL}`)
      const out = redactHeaders({
        Authorization: REAL_TOKEN, 'X-Alt': 'ok', Cookie: `sid=${SYNTHETIC_INVALID_BEARER_SENTINEL}`, 'Proxy-Authorization': SENTINEL,
      })
      assert.equal(out.Authorization, '[redacted]')
      assert.equal(out.Cookie, '[redacted]')
      assert.equal(out['Proxy-Authorization'], '[redacted]', 'sentinel is admitted only on Authorization')
      assert.equal(out['X-Alt'], 'ok')
      for (const v of [`${SENTINEL}-extra`, `${SENTINEL}extra`, `${SENTINEL} other`, `Basic ${SYNTHETIC_INVALID_BEARER_SENTINEL}`, SYNTHETIC_INVALID_BEARER_SENTINEL, `${SENTINEL}\r\nX: y`]) {
        assert.equal(redactHeaders({ Authorization: v }).Authorization, '[redacted]', JSON.stringify(v))
      }
    })
  })

  describe('C15-A 1b: trace compiler keeps the anon sentinel and stays anon', () => {
    const exchange = (headers: Record<string, string>, persona?: string): RecordedRequestExchange => ({
      exchangeId: 'ex_variant', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/reports/summary', status: 200, timestampMs: 2,
      requestHeaders: { 'X-Request-Id': 'r1', ...headers }, ...(persona ? { persona } : {}),
    })
    const compile = (ex: RecordedRequestExchange) => {
      const res = compileTraceToKovoVerifyScript({
        submission: { title: 'header presence guard', vulnClass: 'broken_access_control', exchangeIds: [ex.exchangeId], terminalExchangeId: ex.exchangeId },
        exchanges: [ex], allowedPersonas: ['alice', 'bob'],
      })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      const lines = res.script!.split('\n')
      return { res, step: lines.find(l => l.includes('ch.step('))!, ctrl: lines.find(l => l.includes('ch.control('))! }
    }

    test('1-hop anon sentinel differential: sentinel on the variant, no `as:` anywhere, clean no-header control', () => {
      for (const persona of [undefined, 'anon']) {
        const { res, step, ctrl } = compile(exchange({ Authorization: SENTINEL }, persona))
        assert.ok(step.includes(`"Authorization": ${JSON.stringify(SENTINEL)}`), step)
        assert.equal(step.includes('as:'), false, step)
        assert.equal(ctrl.includes('as:'), false, ctrl)
        assert.equal(/authorization/i.test(ctrl), false, ctrl)
        assert.equal(res.controlSynthesized, true)
        assert.equal(res.warnings.some(w => w.includes('stripped for hygiene')), false)
      }
    })

    test('real/suffixed bearer, cookie, mixed credentials, and authenticated hops are all stripped', () => {
      const stripped: Array<[Record<string, string>, string | undefined]> = [
        [{ Authorization: REAL_TOKEN }, undefined],
        [{ Authorization: `${SENTINEL}-extra` }, undefined],
        [{ Authorization: ` ${SENTINEL}` }, undefined],
        [{ Authorization: SENTINEL, Cookie: 'sid=abcdef0123456789' }, undefined],
        [{ Cookie: 'sid=abcdef0123456789' }, undefined],
        [{ Authorization: SENTINEL }, 'alice'],
      ]
      for (const [headers, persona] of stripped) {
        const { step, ctrl } = compile(exchange(headers, persona))
        assert.equal(/authorization|cookie/i.test(step), false, `${JSON.stringify(headers)} as ${persona}: ${step}`)
        assert.equal(/authorization|cookie/i.test(ctrl), false, ctrl)
        assert.equal(step.includes(SYNTHETIC_INVALID_BEARER_SENTINEL), false)
      }
    })

    test('core predicate is the single source shared by the v9 policy', () => {
      assert.equal(keepReplayHeader, coreKeepReplayHeader)
      assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL }, undefined), true)
      assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL, Cookie: 'a=b' }, 'anon'), false)
      assert.equal(isAnonSentinelOnlyRequest({ Authorization: SENTINEL }, 'alice'), false)
      assert.equal(isAnonSentinelOnlyRequest({ 'X-Request-Id': 'r1' }, undefined), false)
    })
  })

  describe('C15-A 2: signed-URL handler resolves in-file / env-fallback bucket bindings', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c15-bucket-'))
    after(() => rmSync(root, { recursive: true, force: true }))
    const header = ["const { Storage } = require('@google-cloud/storage')", 'const storage = new Storage()', 'const app = require("express")()']
    const sign = "file(req.body.name).getSignedUrl({ version: 'v4', action: 'write', expires: Date.now() + 60000 })"
    const unrelated = [
      "const avatarBucket = 'avatar-bucket'",
      "app.post('/mint-avatar-url', async (req, res) => {",
      `  const bucket = storage.bucket(avatarBucket); const [url] = await bucket.${sign}; res.json({ url })`,
      '})',
    ]
    const variants: Record<string, string[]> = {
      const_literal: ['const bucketName = "acme-upload-bucket"', "app.post('/generate-upload-url', async (req, res) => {", `  const bucket = storage.bucket(bucketName); const [url] = await bucket.${sign}; res.json({ url })`, '})'],
      env_or: ['const bucketName = process.env.BUCKET || "acme-upload-bucket"', "app.post('/generate-upload-url', async (req, res) => {", `  const bucket = storage.bucket(bucketName); const [url] = await bucket.${sign}; res.json({ url })`, '})'],
      inline_nullish: ["app.post('/generate-upload-url', async (req, res) => {", `  const [url] = await storage.bucket(process.env.BUCKET ?? "acme-upload-bucket").${sign}; res.json({ url })`, '})'],
      s3_param: ["const UPLOAD_BUCKET = process.env.BUCKET ?? 'acme-upload-bucket'", "app.post('/generate-upload-url', async (req, res) => {", "  const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: UPLOAD_BUCKET, Key: req.body.name }), { expiresIn: 60 }); res.json({ url })", '})'],
    }
    for (const [name, body] of Object.entries(variants)) {
      test(`${name}: allowedBuckets = the handler's resolved bucket only`, () => {
        const file = `${name}.js`
        writeFileSync(join(root, file), [...header, ...unrelated, ...body].join('\n'))
        const rec = resolveSignedUrlHandlerFromRepo(root, file, '/generate-upload-url', 'POST', '/generate-upload-url')
        assert.ok(rec, name)
        assert.deepEqual(rec.allowedBuckets, ['acme-upload-bucket'])
        const sibling = resolveSignedUrlHandlerFromRepo(root, file, '/mint-avatar-url', 'POST', '/mint-avatar-url')
        assert.deepEqual(sibling?.allowedBuckets, ['avatar-bucket'], 'unrelated handler keeps its own bucket only')
      })
    }

    test('same local name bound to different buckets in two handlers never leaks across handlers', () => {
      mkdirSync(join(root, 'shared'), { recursive: true })
      writeFileSync(join(root, 'shared', 'dup.js'), [
        ...header,
        "app.post('/a-url', async (req, res) => { const name = 'bucket-a'; const bucket = storage.bucket(name); res.json(await bucket." + sign + ') })',
        "app.post('/b-url', async (req, res) => { const name = 'bucket-b'; const bucket = storage.bucket(name); res.json(await bucket." + sign + ') })',
      ].join('\n'))
      assert.deepEqual(resolveSignedUrlHandlerFromRepo(root, 'shared/dup.js', '/a-url', 'POST', '/a-url')?.allowedBuckets, ['bucket-a'])
      assert.deepEqual(resolveSignedUrlHandlerFromRepo(root, 'shared/dup.js', '/b-url', 'POST', '/b-url')?.allowedBuckets, ['bucket-b'])
    })
  })

  describe('C15-A 3: SCA metadata, concrete SCA routes, and verify_corroborated reminders', () => {
    test('parseCodeGuidedFields preserves packageName / advisoryId', () => {
      const f = parseCodeGuidedFields({ evidenceSource: 'sca_config', packageName: ' example-auth-lib ', advisoryId: 'GHSA-xxxx-yyyy-zzzz' }, ['svc/package.json'], 'svc/package.json')
      assert.equal(f.packageName, 'example-auth-lib')
      assert.equal(f.advisoryId, 'GHSA-xxxx-yyyy-zzzz')
      const none = parseCodeGuidedFields({}, ['svc/a.ts'], 'svc/a.ts')
      assert.equal('packageName' in none || 'advisoryId' in none, false)
    })

    test('promoteDeterministicHypotheses skips `{placeholder}` routes in favor of concrete routes', () => {
      const lead = { packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz', severity: 'high', matchKind: 'confirmed_config_match', file: 'svc/package.json', summary: 'config match' } as const
      const [h] = promoteDeterministicHypotheses({ units: [], allowedOrigins: [ORIGIN], scaLeads: [{ ...lead, routes: ['POST /api/collections/{authCollection}/request-password-reset', 'POST /api/collections/users/request-password-reset'] }] })
      assert.equal(h?.pathTemplate, '/api/collections/users/request-password-reset')
      assert.equal(h?.packageName, 'example-auth-lib')
      assert.equal(h?.advisoryId, 'GHSA-xxxx-yyyy-zzzz')
      const [fallback] = promoteDeterministicHypotheses({ units: [], allowedOrigins: [ORIGIN], scaLeads: [{ ...lead, routes: ['POST /api/collections/{authCollection}/auth'] }] })
      assert.equal(fallback?.routeOrAction?.includes('{authCollection}'), true, 'falls back to the first route when all are templated')
    })

    test('reminder fires only for corroborated leads on the live origin and eligible statuses', () => {
      const sca = { id: 'h1', summary: 's', origin: ORIGIN, evidenceSource: 'sca_config' } as const
      const signed = { id: 'h2', summary: 's', origin: ORIGIN, anomalyKind: 'unbounded_upload', authCheck: 'missing:content_length_range' } as const
      const plain = { id: 'h3', summary: 's', origin: ORIGIN, sinkKind: 'sql' } as const
      for (const status of [200, 201, 400, 422]) {
        const hint = renderVerifyCorroboratedReminder([sca, signed], { origin: `${ORIGIN}/`, status })
        assert.ok(hint?.includes('verify_corroborated'), String(status))
        assert.ok(hint?.includes('sca_corroborated_cve') && hint.includes('signed_url_upload_policy'))
      }
      assert.equal(renderVerifyCorroboratedReminder([sca], { origin: ORIGIN, status: 500 }), undefined)
      assert.equal(renderVerifyCorroboratedReminder([sca], { origin: 'https://other.example.com', status: 200 }), undefined)
      assert.equal(renderVerifyCorroboratedReminder([plain], { origin: ORIGIN, status: 200 }), undefined)
      assert.equal(renderVerifyCorroboratedReminder(undefined), undefined)
      assert.ok(renderVerifyCorroboratedReminder([{ ...sca, origin: undefined }])?.includes('verify_corroborated'), 'nudge form (no origin/status)')
    })

    test('live http_send verifyHint and the turn-10 nudge mention verify_corroborated on a corroborated-lead card', async () => {
      const origin = 'http://127.0.0.1:43011'
      const routes: GridRoute[] = [{ routeKey: `${origin} POST /api/users/forgot-password`, origin, method: 'POST', pathTemplate: '/api/users/forgot-password', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true }]
      const principals: GridPrincipal[] = [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false } as GridPrincipal]
      const lead = { id: 'wb_det_sca_1', origin, method: 'GET', pathTemplate: '/api/users/profile', routeOrAction: 'GET /api/users/profile', assetKey: 'identity_access', category: 'identity_access', priority: 94, summary: 'confirmed config match', evidenceSource: 'sca_config', packageName: 'example-auth-lib', advisoryId: 'GHSA-xxxx-yyyy-zzzz', file: 'svc/package.json' }
      const hints: string[] = [], nudges: string[] = []
      {
        using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
        await runOption7V9Engine({
          leadMarketEnabled: false,
          runId: 'run_c15_corroborated_nudge', routes, principals, maxTurnsPerBranch: 12, assetConcurrency: 1,
          codeAuditHypotheses: [lead as unknown as CodeAuditHypothesis],
          transport: async () => ({ status: 200, exchangeId: 'wire_ok', bodyText: '{"ok":true}' }),
          verifier: async () => ({ verified: false, reason: 'not used' }),
          turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
            const last = req.messages[req.messages.length - 1]
            if (last?.role === 'tool') { try { const r = JSON.parse(last.content) as { verifyHint?: unknown }; if (typeof r.verifyHint === 'string') hints.push(r.verifyHint) } catch { /* non-JSON summary */ } }
            for (const m of req.messages) if (m.role === 'user' && m.content.startsWith('Action nudge:') && !nudges.includes(m.content)) nudges.push(m.content)
            return req.turn <= 11 ? [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: `/api/users/profile?n=${req.turn}` }] : [{ tool: 'complete', summary: 'done' }]
          },
        })
      }
      assert.ok(hints.some(h => h.includes('verify_corroborated') && h.includes('sca_corroborated_cve')), JSON.stringify(hints.slice(0, 3)))
      assert.ok(nudges.length > 0 && nudges.every(n => n.includes('verify_corroborated') && n.includes('sca_corroborated_cve')), JSON.stringify(nudges))
    })
  })
})

// Consolidated from tests/v9-2persona-idor-compiler.test.ts.
describe('two-persona IDOR compiler and adapter', () => {
  /**
   * Stream 2A (idor-2persona-compiler) — hermetic, non-kernel compiler/adapter guards for 2-persona victim-setup IDOR:
   *   1. (Audit #8 D1) an owner persona's 2xx create preceding a different attacker persona's terminal read compiles with
   *      the owner hop as `role: "setup"` + `as: <owner>` and the attacker as the terminal `role: "probe"` actor, bound to
   *      the owner hop's fresh id; denied controls (anon or attacker) are preserved.
   *   2. Elevated / multi-tenant owners are never tagged `ownerSetup`.
   *   3. (Audit #8 D2) `vulnClassForInvariant` routes 2-persona ordinary-member drafts to an object-level authorization class.
   *   4. (Audit #8 D8) a create's unique email leaf gets a fresh nonce even when an earlier response echoed that email.
   *   5. (Audit #8 D12) persona origin-scope stripping is reported, and an ownerSetup exchange is never replayed anonymously.
   * Synthetic benign fixtures only (no benchmark app names, routes, or literals).
   */

  const ORIGIN = 'https://app.example.test'
  const ex = (e: Partial<RecordedRequestExchange> & Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status' | 'timestampMs'>): RecordedRequestExchange => ({ origin: ORIGIN, ...e })
  const lineOf = (script: string, needle: string): string => script.split('\n').find(l => l.includes(needle)) ?? ''

  function ownerTrace(controlPersona?: string, controlStatus = 401, owner = 'user-a'): RecordedRequestExchange[] {
    return [
      ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: owner, requestJson: { title: 'quarterly notes' }, responseJson: { id: 'doc_42', title: 'quarterly notes' }, timestampMs: 1 }),
      ex({ exchangeId: 'e_ctrl', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: controlStatus, ...(controlPersona ? { persona: controlPersona } : {}), responseJson: { error: 'denied' }, timestampMs: 2 }),
      ex({ exchangeId: 'e_read', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: 200, persona: 'user-b', responseJson: { id: 'doc_42', title: 'quarterly notes' }, timestampMs: 3 }),
    ]
  }

  describe('Audit #8 D1: owner-setup hop compiles as role setup with the OWNER persona', () => {
    for (const [label, ctrlPersona, ctrlStatus] of [['anon 401', undefined, 401], ['user-b 403', 'user-b', 403], ['user-b 404', 'user-b', 404]] as const) {
      test(`user-a create -> user-b read with ${label} control`, () => {
        const res = compileTraceToKovoVerifyScript({
          submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read', controlExchangeId: 'e_ctrl', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
          exchanges: ownerTrace(ctrlPersona, ctrlStatus), allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
        })
        assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
        const script = res.script!
        const step1 = lineOf(script, 'const step_1 = await ch.step('), step2 = lineOf(script, 'const step_2 = await ch.step(')
        assert.match(step1, /as: "user-a"/, 'owner hop keeps its owner persona')
        assert.doesNotMatch(step1, /as: "user-b"/)
        assert.match(step1, /role: "setup"/)
        assert.match(step2, /as: "user-b"/)
        assert.match(step2, /role: "probe"/)
        assert.doesNotMatch(step2, /\/api\/docs\/doc_42/, 'terminal path is bound to the owner hop fresh id, not the literal')
        assert.ok(res.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2), 'value binding step_1 -> step_2')
        assert.equal(res.controlSynthesized, false, 'observed denied control is preserved')
        const ctrl = lineOf(script, 'const ctrl =')
        if (ctrlPersona) assert.match(ctrl, /ch\.control\(.*as: "user-b"/)
        else {
          assert.match(ctrl, /ctx\.http_send\(.*arm: "control"/, 'anon denied control stays anonymous')
          assert.doesNotMatch(ctrl, /as: "/)
        }
        assert.ok(res.warnings.some(w => w.includes('Owner-setup hop') && w.includes('"user-a"')))
      })
    }

    test('auto-detects a cross-actor create-shaped prereq without an explicit tag', () => {
      const res = compileTraceToKovoVerifyScript({
        submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read' },
        exchanges: ownerTrace(), allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
      })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      assert.match(lineOf(res.script!, 'const step_1 = await ch.step('), /as: "user-a".*role: "setup"/)
      assert.match(lineOf(res.script!, 'const step_2 = await ch.step('), /as: "user-b"/, 'attacker inferred as the terminal actor, not the owner')
    })

    test('elevated and multi-tenant owners are never emitted as ownerSetup', () => {
      for (const owner of ['admin', 'user-a__tenant2']) {
        const res = compileTraceToKovoVerifyScript({
          submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_read'], terminalExchangeId: 'e_read', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
          exchanges: ownerTrace(undefined, 401, owner), allowedPersonas: [owner, 'user-b'], runOrigin: ORIGIN,
        })
        assert.ok(!res.script || !/role: "setup"/.test(lineOf(res.script, 'const step_1 = await ch.step(')), owner)
        assert.ok(res.warnings.some(w => w.includes('ownerSetup tag on exchange "e_create" ignored')), owner)
        assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: owner }, 'user-b'), false, owner)
      }
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'admin'), false, 'elevated terminal actor')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'user-b'), true)
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'user-a'), false, 'same actor')
      assert.equal(isOwnerSetupHop({ method: 'GET', status: 200, personaId: 'user-a' }, 'user-b'), false, 'read-only')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 403, personaId: 'user-a' }, 'user-b'), false, 'non-2xx')
    })
  })

  function draftOf(hops: Array<{ exchangeId: string; method: string; status: number; personaId?: string }>): CompiledReplayDraft {
    return {
      causalEdges: [], terminal: { impactTier: 'read_disclosure' },
      hops: hops.map((h, i) => ({ hopId: `hop_${i + 1}`, seq: i + 1, origin: ORIGIN, path: '/api/docs', consumedCapabilities: [], mintedCapabilities: [], derivations: [], ...h })),
    } as unknown as CompiledReplayDraft
  }
  const inv = (kind: SecurityInvariant['kind']): SecurityInvariant => ({ id: 'i1', kind, targetRouteKeys: [], requiredEvidence: [], priority: 1 })

  describe('Audit #8 D2: vulnClassForInvariant routes 2-persona ordinary-member IDOR drafts', () => {
    const twoPersona = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'user-a' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
    test('owner-setup draft without multi-tenant actor -> bola', () => {
      assert.deepEqual(ownerSetupExchangeIds(twoPersona.hops), ['h1'])
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false), 'bola')
      assert.equal(vulnClassForInvariant(inv('privilege_boundary'), twoPersona, false), 'bola')
    })
    test('differing tenantRefs -> cross_tenant_data_access', () => {
      const meta = [{ handle: 'user-a', tenantRef: 'tenant-1' }, { handle: 'user-b', tenantRef: 'tenant-2' }]
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false, meta), 'cross_tenant_data_access')
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, false, [{ handle: 'user-a', tenantRef: 'tenant-1' }, { handle: 'user-b', tenantRef: 'tenant-1' }]), 'bola')
    })
    test('elevated owner, same actor, and unrelated invariants keep their prior routing', () => {
      const adminOwner = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'admin' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), adminOwner, false), 'broken_access_control')
      const sameActor = draftOf([{ exchangeId: 'h1', method: 'POST', status: 201, personaId: 'user-b' }, { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'user-b' }])
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), sameActor, false), 'broken_access_control')
      assert.equal(vulnClassForInvariant(inv('credential_revocation'), twoPersona, false), 'temporal_revocation')
      assert.equal(vulnClassForInvariant(inv('tenant_isolation'), twoPersona, true), 'cross_tenant_data_access')
    })
  })

  describe('Audit #8 D8: create-shaped unique leaf binds fresh before value lookup', () => {
    test('email echoed by an earlier response still gets a fresh nonce on the create', () => {
      const exchanges = [
        ex({ exchangeId: 'e_list', method: 'GET', pathAndQuery: '/api/invites', status: 200, persona: 'user-a', responseJson: { items: [{ email: 'qa-member@example.test', teamId: 'team_5521' }] }, timestampMs: 1 }),
        ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/members', status: 201, persona: 'user-a', requestJson: { email: 'qa-member@example.test', teamId: 'team_5521' }, responseJson: { id: 'mem_7781' }, timestampMs: 2 }),
      ]
      const res = compileTraceToKovoVerifyScript({ submission: { title: 'member create', vulnClass: 'broken_access_control', exchangeIds: ['e_list', 'e_create'], terminalExchangeId: 'e_create' }, exchanges, allowedPersonas: ['user-a'], runOrigin: ORIGIN })
      assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
      const create = res.script!.split('\n').filter(l => l.includes('await ch.step(')).at(-1)!
      assert.match(create, /hopId: "step_2"/, 'listing stays linked (teamId flows from it), so the echoed email was a lookup candidate')
      assert.ok(res.inferredBindings.some(b => b.fromStep === 1 && b.toStep === 2 && b.target === 'body:teamId'), 'non-unique id still binds to the listing')
      assert.match(create, /email: uniq_1\b/, 'create body email bound to the fresh per-attempt variable')
      assert.ok(!res.inferredBindings.some(b => b.target === 'body:email'), 'no value binding back to the echoed listing value')
      assert.match(res.script!, /const uniq_1 = "qa-member" \+ _kovoUniq \+ "@example\.test"/)
    })
  })

  describe('Audit #8 D12: persona origin-scope stripping is never silent', () => {
    const HUB = 'https://hub.example.test'
    const draft = { hops: [], terminal: { origin: ORIGIN } } as unknown as CompiledReplayDraft
    const scopes = new Map<string, readonly string[] | undefined>([['user-a', [ORIGIN]], ['user-b', undefined]])
    const exchanges = [
      ex({ exchangeId: 'e_hub', origin: HUB, method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: 'user-a', timestampMs: 1 }),
      ex({ exchangeId: 'e_read', method: 'GET', pathAndQuery: '/api/docs/doc_42', status: 200, persona: 'user-b', timestampMs: 2 }),
    ]
    test('stripped persona emits a structured warning', () => {
      const r = scopeV9TraceInputs({ draft, matched: { exchangeIds: ['e_hub', 'e_read'] }, compileExchanges: exchanges, allowedPersonas: ['user-a', 'user-b'], scopes })
      assert.ok(!('reason' in r))
      if ('reason' in r) return
      assert.equal(r.compileExchanges.find(e => e.exchangeId === 'e_hub')?.persona, undefined)
      assert.ok(r.warnings.some(w => w.startsWith(V9_PERSONA_STRIPPED_ORIGIN_SCOPE) && w.includes('"e_hub"') && w.includes(HUB)))
    })
    test('an ownerSetup exchange outside its persona allowlist fails fast', () => {
      const r = scopeV9TraceInputs({ draft, matched: { exchangeIds: ['e_hub', 'e_read'] }, compileExchanges: exchanges, allowedPersonas: ['user-a', 'user-b'], scopes, ownerSetupExchangeIds: ['e_hub'] })
      assert.ok('reason' in r)
      if ('reason' in r) assert.ok(r.reason.startsWith(V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST) && r.reason.includes('ownerSetup'))
    })
  })

  describe('Stream 7: normalized sibling anon control, write readback, and origin scoping', () => {
    test('owner-setup chain preserves an observed anon 401/403 control on a normalized sibling path (GET & PATCH) and rejects mismatched method/route', () => {
      for (const [method, termPath, ctrlPath, ctrlStatus] of [
        ['GET', '/api/docs/doc_42', '/api/docs/probe-0', 401],
        ['PATCH', '/api/docs/doc_42', '/api/docs/probe-0', 403],
      ] as const) {
        const exchanges: RecordedRequestExchange[] = [
          ex({ exchangeId: 'e_ctrl', method, pathAndQuery: ctrlPath, status: ctrlStatus, responseJson: { error: 'denied' }, timestampMs: 1 }),
          ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: 'user-a', requestJson: { title: 'private' }, responseJson: { id: 'doc_42', title: 'private' }, timestampMs: 2 }),
          ex({ exchangeId: 'e_term', method, pathAndQuery: termPath, status: 200, persona: 'user-b', ...(method === 'PATCH' ? { requestJson: { title: 'edited' } } : {}), responseJson: { id: 'doc_42', title: 'edited' }, timestampMs: 3 }),
        ]
        const res = compileTraceToKovoVerifyScript({
          submission: { title: 'doc idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_term'], terminalExchangeId: 'e_term', controlExchangeId: 'e_ctrl', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
          exchanges, allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
        })
        assert.equal(res.ok, true, res.uncompilableReasons.join('; '))
        assert.equal(res.controlSynthesized, false, `${method} normalized sibling anon ${ctrlStatus} control must be preserved`)
        const ctrl = lineOf(res.script!, 'const ctrl =')
        assert.match(ctrl, new RegExp(`ctx\\.http_send\\("${ctrlPath.replace(/\//g, '\\/')}",.*method: "${method}".*arm: "control"`))
        assert.doesNotMatch(ctrl, /as: "/, 'preserved anon sibling control must stay credential-less')
      }

      // Wrong method (GET control for PATCH terminal) is rejected and falls back to synthesized anonymous control.
      const mismatch = compileTraceToKovoVerifyScript({
        submission: { title: 'doc write idor', vulnClass: 'bola', exchangeIds: ['e_create', 'e_term'], terminalExchangeId: 'e_term', controlExchangeId: 'e_ctrl', attackerPersona: 'user-b', ownerSetupExchangeIds: ['e_create'] },
        exchanges: [
          ex({ exchangeId: 'e_ctrl', method: 'GET', pathAndQuery: '/api/docs/probe-0', status: 401, responseJson: { error: 'denied' }, timestampMs: 1 }),
          ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/docs', status: 201, persona: 'user-a', requestJson: { title: 'private' }, responseJson: { id: 'doc_42', title: 'private' }, timestampMs: 2 }),
          ex({ exchangeId: 'e_term', method: 'PATCH', pathAndQuery: '/api/docs/doc_42', status: 200, persona: 'user-b', requestJson: { title: 'edited' }, responseJson: { id: 'doc_42', title: 'edited' }, timestampMs: 3 }),
        ],
        allowedPersonas: ['user-a', 'user-b'], runOrigin: ORIGIN,
      })
      assert.equal(mismatch.ok, true)
      assert.equal(mismatch.controlSynthesized, true)
      assert.match(lineOf(mismatch.script!, 'const ctrl ='), /ctx\.http_send\(.*method: "PATCH".*arm: "control"/)
      assert.doesNotMatch(lineOf(mismatch.script!, 'const ctrl ='), /as: "/)
    })

    test('matchHostExchangeIds scopes victim-setup hops to terminal origin and wires observed post-mutation readback', () => {
      const OTHER = 'https://other.example.test'
      const recorded = [
        { exchangeId: 'h_other_create', origin: OTHER, method: 'POST', pathAndQuery: '/api/notes', persona: 'user-a', status: 201 },
        { exchangeId: 'h_ctrl', origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/notes/probe-0', status: 401 },
        { exchangeId: 'h_create', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes', persona: 'user-a', status: 201 },
        { exchangeId: 'h_patch', origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/notes/note_1', persona: 'user-b', status: 200 },
        { exchangeId: 'h_rb', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/notes/note_1', persona: 'user-a', status: 200 },
      ]
      const matched = matchHostExchangeIds({
        terminal: {
          origin: ORIGIN, method: 'PATCH', path: '/api/notes/note_1', status: 200,
          readbacks: { postMutation: { source: 'observed', request: { origin: ORIGIN, method: 'GET', path: '/api/notes/note_1', personaId: 'user-a' } } },
        },
        control: { source: 'observed', observedStatus: 401, request: { origin: ORIGIN, method: 'PATCH', path: '/api/notes/probe-0' } },
        hops: [
          { hopId: 'hop_0', origin: OTHER, method: 'POST', path: '/api/notes', status: 201, personaId: 'user-a', derivations: [] },
          { hopId: 'hop_1', origin: ORIGIN, method: 'POST', path: '/api/notes', status: 201, personaId: 'user-a', derivations: [] },
          { hopId: 'hop_2', origin: ORIGIN, method: 'PATCH', path: '/api/notes/note_1', status: 200, personaId: 'user-b', derivations: [] },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
      }, recorded, 'bola', { victimSetup: true })
      assert.deepEqual(matched.exchangeIds, ['h_create', 'h_patch'])
      assert.equal(matched.controlExchangeId, 'h_ctrl')
      assert.equal(matched.readbackExchangeId, 'h_rb')
    })
  })
})

// Consolidated from tests/v9-verify-chain-allowlist.test.ts.
describe('verify_chain persona allowlist scoping and plan-chunk resilience', () => {
  /**
   * C4-A: verify_chain persona originAllowlist scoping + wb_plan 15/15 multi-repo floor + chunk JSON resilience.
   * Behavioral only: compiled verify scripts are EXECUTED against a recording fake `ctx` (no source-text regexes).
   */

  const ACADEMY = 'https://academy.example.test'
  const UPLOAD = 'https://upload.example.test'
  const FILE_ID = 'img_7f3a91c2'

  interface SentRequest { readonly origin: string; readonly path: string; readonly persona?: string }

  /** Execute a compiled `kovo_verify` script against a recording fake ctx; returns every request it would send. */
  async function runScript(script: string, runOrigin: string): Promise<SentRequest[]> {
    const sent: SentRequest[] = []
    const send = async (target: unknown, opts?: Record<string, unknown>) => {
      const t = (typeof target === 'string' ? { path: target } : target ?? {}) as { origin?: string; path?: string; url?: string }
      const rawPath = t.url ?? t.path ?? '/'
      const absolute = /^https?:\/\//.test(rawPath)
      const persona = typeof opts?.as === 'string' ? opts.as : typeof opts?.persona === 'string' ? opts.persona : undefined
      sent.push({ origin: absolute ? new URL(rawPath).origin : (t.origin ?? runOrigin), path: absolute ? new URL(rawPath).pathname : rawPath, ...(persona ? { persona } : {}) })
      return { status: 200, json: { id: FILE_ID, fileId: FILE_ID }, headers: {}, body: '', exchangeId: `ex_${sent.length}` }
    }
    const known: Record<string, unknown> = {
      control: send, step: send, readback: send, seal: async () => FILE_ID, prove: async () => ({ reason: 'ok' }),
      race: async (opts: { requests?: Array<Record<string, unknown>> }) => Promise.all((opts.requests ?? []).map(r => send(r, r))),
    }
    const ch = new Proxy(known, { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : () => ({})) })
    const ctx = new Proxy({ chain: () => ch, http_send: send, http: send, result: (r: unknown) => r } as Record<string, unknown>,
      { get: (o, k) => (typeof k === 'string' && k in o ? o[k] : async () => ({})) })
    const mod = await import(`data:text/javascript,${encodeURIComponent(script)}`) as { default: (c: unknown) => Promise<unknown> }
    await mod.default(ctx)
    return sent
  }

  const hop = (hopId: string, exchangeId: string, seq: number, origin: string, path: string, personaId?: string) => ({
    hopId, exchangeId, seq, origin, method: 'GET', path, status: 200, ...(personaId ? { personaId } : {}),
    consumedCapabilities: [], mintedCapabilities: [], derivations: [],
  })

  /** Cross-origin trace: user-a reads its profile on academy, then the hypothesis reads a file on upload. */
  function crossOriginTrace(terminalStatus: number) {
    const draft = {
      hops: [hop('hop_1', 'r_me', 1, ACADEMY, '/api/me', 'user-a'), hop('hop_2', 'r_file', 2, UPLOAD, `/files/${FILE_ID}`, 'user-a')],
      terminal: { exchangeId: 'r_file', origin: UPLOAD, method: 'GET', path: `/files/${FILE_ID}`, status: terminalStatus, resourceFamily: 'files', impactTier: 'read_disclosure', forced: false, candidateRanking: [], readbacks: {} },
      control: { source: 'synthesized', request: { origin: UPLOAD, method: 'GET', path: `/files/${FILE_ID}`, personaId: 'user-a' }, expectedStatus: [401, 403] },
    } as unknown as CompiledReplayDraft
    const exchanges: RecordedRequestExchange[] = [
      { exchangeId: 'r_me', origin: ACADEMY, method: 'GET', pathAndQuery: '/api/me', persona: 'user-a', status: 200, responseJson: { id: 'usr_51c0de77', fileId: FILE_ID }, timestampMs: 1 },
      { exchangeId: 'r_file', origin: UPLOAD, method: 'GET', pathAndQuery: `/files/${FILE_ID}`, status: terminalStatus, responseJson: { id: FILE_ID }, timestampMs: 2 },
    ]
    return { draft, exchanges, matched: { exchangeIds: ['r_me', 'r_file'], terminalExchangeId: 'r_file' } }
  }

  const grant = { personas: new Map([['user-a', { originAllowlist: [ACADEMY] }]]) } as unknown as Parameters<typeof v9PersonaOriginScopesFromGrant>[0]

  test('verify_chain: user-a (academy-only allowlist) is never bound to upload requests, but still runs on academy', async () => {
    const { draft, exchanges, matched } = crossOriginTrace(200)
    const base = { draft, matched, vulnClass: 'broken_access_control', compileExchanges: exchanges, allowedPersonas: ['user-a'], personaMetadata: [{ handle: 'user-a' }] }

    // Unscoped (pre-fix) compile reproduces the failure mode: an upload request bound to user-a (broker-guaranteed denial).
    const unscoped = compileV9TraceScript(base)
    assert.ok(unscoped.script, unscoped.reason ?? "compile failed")
    const before = await runScript(unscoped.script, UPLOAD)
    assert.ok(before.some(r => r.origin === UPLOAD && r.persona === 'user-a'), 'fixture must reproduce the disallowed binding')

    const scoped = compileV9TraceScript({ ...base, personaOriginScopes: v9PersonaOriginScopesFromGrant(grant) })
    assert.ok(scoped.script, scoped.reason ?? "compile failed")
    const sent = await runScript(scoped.script, UPLOAD)
    assert.ok(sent.some(r => r.origin === UPLOAD), 'the upload terminal is still exercised')
    assert.deepEqual(sent.filter(r => r.origin === UPLOAD && r.persona === 'user-a'), [], 'user-a must never be emitted on upload')
    assert.ok(sent.some(r => r.origin === ACADEMY && r.persona === 'user-a'), 'user-a must still be emitted on academy')
  })

  test('verify_chain: a principal outside its allowlist on a step that needs auth fails fast pre-compile', () => {
    const { draft, exchanges, matched } = crossOriginTrace(401)
    const res = compileV9TraceScript({
      draft, matched, vulnClass: 'broken_access_control', compileExchanges: exchanges, allowedPersonas: ['user-a'],
      personaMetadata: [{ handle: 'user-a' }], personaOriginScopes: v9PersonaOriginScopesFromGrant(grant),
    })
    assert.equal(res.script, undefined, 'no script => no Docker container boot that is guaranteed to exit 1')
    assert.ok(res.reason?.startsWith(V9_ORIGIN_NOT_IN_PERSONA_ALLOWLIST), res.reason ?? "no reason")
    assert.ok(res.reason?.includes(UPLOAD) && res.reason.includes(ACADEMY), res.reason ?? "no reason")
  })

  test('verify_chain: script guard scopes absolute-URL, keyed-origin and race-object requests per origin', async () => {
    const scopes = new Map<string, readonly string[] | undefined>([['user-a', [ACADEMY]], ['user-b', undefined]])
    const script = [
      'export default async function (ctx) {',
      '  const ch = ctx.chain("c", "broken_access_control")',
      `  const ctrl = await ch.control("${UPLOAD}/files/${FILE_ID}", { method: "GET", as: "user-a", session: "ctrl_clean" })`,
      `  await ctx.http_send("${ACADEMY}/api/me", { method: "GET", as: "user-a", role: "setup" })`,
      `  await ctx.http_send({ origin: "${ACADEMY}", path: "/api/me" }, { method: "GET", as: "user-a" })`,
      `  await ctx.http_send("/files/${FILE_ID}", { as: "user-a", method: "GET" })`,
      `  await ch.step("/files/${FILE_ID}", { method: "GET", as: "user-b" })`,
      `  await ch.race({ requests: [{ origin: "${ACADEMY}", path: "/api/me", method: "POST", as: "user-a" }, { path: "/files/${FILE_ID}", method: "POST", as: "user-a" }] })`,
      '  return ctx.result({ title: "t" })',
      '}',
    ].join('\n')
    const guarded = scopeV9ScriptPersonas(script, UPLOAD, scopes)
    assert.deepEqual(guarded.stripped, [{ persona: 'user-a', origin: UPLOAD }])
    const sent = await runScript(guarded.script, UPLOAD)
    assert.equal(sent.length, 7)
    assert.deepEqual(sent.filter(r => r.persona === 'user-a').map(r => r.origin), [ACADEMY, ACADEMY, ACADEMY])
    assert.deepEqual(sent.filter(r => r.origin === UPLOAD && r.persona === 'user-a'), [])
    assert.ok(sent.some(r => r.origin === UPLOAD && r.persona === 'user-b'), 'unrestricted personas are untouched')
    assert.equal(scopeV9ScriptPersonas(script, UPLOAD, undefined).script, script, 'no scopes => byte-identical script')
  })

  // ---- wb_plan multi-repo floor ------------------------------------------------------------------------------------

  const ORG = 'acme-org'
  function put(root: string, rel: string, content: string): void {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content, 'utf8')
  }
  const routeModule = (name: string): string => [
    `import express from 'express'`, `const router = express.Router()`,
    `router.get('/api/${name}/:id', (req, res) => res.json({ id: req.params.id }))`,
    `router.post('/api/${name}', (req, res) => res.json({ ok: true }))`, `export default router`, '',
  ].join('\n')

  test('wb_plan packing: 15/15 repos packed even when 2 repos have zero route-scored files', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c4-floor-'))
    try {
      const routeRepos = Array.from({ length: 13 }, (_, i) => `svc-${String(i).padStart(2, '0')}`)
      for (const repo of routeRepos) {
        put(root, `${ORG}/${repo}/package.json`, JSON.stringify({ name: repo }))
        for (let f = 0; f < 6; f += 1) put(root, `${ORG}/${repo}/src/routes/${repo}-r${f}.ts`, routeModule(`${repo}-r${f}`))
      }
      // Code-only repos: no route patterns, zero/negative path signal.
      put(root, `${ORG}/zz-batch/package.json`, JSON.stringify({ name: 'zz-batch' }))
      put(root, `${ORG}/zz-batch/src/index.ts`, 'export function run(n: number) { return n * 2 }\n')
      put(root, `${ORG}/zz-batch/src/helpers.ts`, 'export const twice = (n: number) => n * 2\n')
      put(root, `${ORG}/zz-cron/package.json`, JSON.stringify({ name: 'zz-cron' }))
      put(root, `${ORG}/zz-cron/src/index.ts`, 'export const tick = () => Date.now()\n')

      let calls = 0
      const turnDriver: Option7TurnDriver = async () => { calls += 1; return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] } as unknown as InvestigatorAction] }
      const res = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver, maxParallelChunks: 6 })
      assert.equal(res.reposDetected, 15)
      assert.equal(res.reposPacked, 15, `every repo must get >=1 packed file (packed ${res.filesPacked})`)
      const packed = res.chunkResults.flatMap(c => c.files)
      for (const repo of [...routeRepos, 'zz-batch', 'zz-cron']) assert.ok(packed.some(f => f.startsWith(`${ORG}/${repo}/`)), `starved ${repo}`)
      assert.ok(packed.includes(`${ORG}/zz-batch/src/index.ts`), 'floor prefers the entry file on score ties')
      assert.ok(calls >= 1)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('interleaveFairShare: round-1 floor deals every group its best item before any positive tail', () => {
    const items = [
      ...Array.from({ length: 5 }, (_, i) => ({ g: 'a', s: 40 - i, p: `a/r${i}.ts` })),
      { g: 'b', s: 0, p: 'b/src/helpers.ts' }, { g: 'b', s: 0, p: 'b/src/index.ts' },
    ]
    const out = interleaveFairShare(items, x => x.g, x => x.s, undefined, x => (x.p.endsWith('/index.ts') ? 1 : 0))
    assert.deepEqual(out.slice(0, 2).map(x => x.p), ['a/r0.ts', 'b/src/index.ts'])
    assert.equal(out.length, items.length)
    assert.equal(new Set(out).size, items.length)
  })

  // ---- wb_plan chunk JSON resilience -------------------------------------------------------------------------------

  const HYP = { title: 'Academy profile cross-tenant read', priority: 90, invariant: 'tenant_isolation', routes: ['GET /api/me'], steps: [`1. as user-a call GET ${ACADEMY}/api/me`] }

  test('wb_plan chunk parser: fenced, prose-wrapped and trailing-text JSON all parse as complete payloads', () => {
    const payload = JSON.stringify({ hypotheses: [HYP] })
    const variants = [
      `Here is the plan:\n\`\`\`json\n${payload}\n\`\`\`\nThanks!`,
      `\`\`\`json ${payload}\`\`\``,
      `Sure! ${payload} Notes: see [appendix] {end}`,
      `[note] preface ${JSON.stringify([HYP])} trailing } ] text`,
    ]
    for (const text of variants) {
      const res = extractHypothesesFromActions([{ summary: text } as unknown as InvestigatorAction])
      assert.equal(res.source, 'json_text', `${text.slice(0, 40)} -> ${res.source}: ${res.parseFailure ?? ''}`)
      assert.equal(res.items.length, 1)
    }
    const bad = extractHypothesesFromActions([{ summary: 'I could not find anything noteworthy in this chunk.' } as unknown as InvestigatorAction])
    assert.equal(bad.source, 'parse_error')
    assert.ok(bad.rawText && bad.rawText.length > 0, 'parse_error keeps the raw text for the one repair turn')
  })

  test('wb_plan chunk: one compact repair turn recovers a malformed chunk; a failed repair never loops', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c4-repair-'))
    try {
      put(root, 'package.json', JSON.stringify({ name: 'academy' }))
      put(root, 'src/routes/me.ts', routeModule('me'))
      const branches: string[] = []
      const recovering: Option7TurnDriver = async req => {
        branches.push(req.branchId)
        if (!req.branchId.endsWith('_repair')) return [{ summary: 'Hypotheses: title Academy profile read, route GET /api/me (malformed, not JSON' } as unknown as InvestigatorAction]
        return [{ tool: 'submit_whitebox_hypotheses', hypotheses: [HYP] } as unknown as InvestigatorAction]
      }
      const ok = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver: recovering })
      assert.equal(ok.chunksTotal, 1)
      assert.equal(ok.chunkResults[0]?.status, 'ok')
      assert.equal(ok.chunkResults[0]?.repairAttempted, true)
      assert.equal(ok.parseFailures, 0)
      assert.equal(ok.hypothesesCount, 1)
      assert.deepEqual(branches, ['wb_plan_root', 'wb_plan_root_repair'])

      let calls = 0
      const broken: Option7TurnDriver = async () => { calls += 1; return [{ summary: 'still not JSON' } as unknown as InvestigatorAction] }
      const failed = await planWhiteBoxHypothesesDetailed({ repoDir: root, allowedOrigins: [ACADEMY], allowedPersonas: ['user-a'], turnDriver: broken })
      assert.equal(calls, 2, 'at most ONE repair turn per chunk')
      assert.equal(failed.chunkResults[0]?.status, 'parse_error')
      assert.match(failed.chunkResults[0]?.error ?? '', /repair turn failed/)
      assert.equal(failed.parseFailures, 1)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
