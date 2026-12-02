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
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'

import { readRunMetadata, resolveApprovedOrigins } from '../scripts/v9-replay-dogfood-trajectories.ts'
import { compileCausalReplayDraft, type BrokerExchangeRecord } from '../src/server/v9/causal-autocompiler.ts'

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
