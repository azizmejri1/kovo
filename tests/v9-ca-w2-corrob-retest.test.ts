/**
 * CA-W2 D (`ca-w2-corrob-retest`) — hermetic (<5s) class guards for the corroborator → replay_specs → retest/export
 * seam and the v9 host-only trace plane (CA-Audit #10 D2a, D3, D4 replay-spec half, D5):
 *   1. D3: confirmed corroborated findings persist a schema-valid `http_chain` spec (control + probe from the host
 *      differential pair) plus a host-bound `kernelCorroboration` envelope. Export promotes it out of `legacy` only when
 *      the envelope's receipt digest matches the host proof column, so a spec-authored envelope cannot forge it.
 *   2. D5: repeat confirmed `verify_corroborated` calls do not re-count `onConfirmed`, coverage, `ctx.confirmed`, or bus publishes.
 *   3. Telemetry: `v9.option7.corroborated_verify` carries structured non-secret call params for trajectory replay.
 *   4. D4: `preserveAnonSentinelOnProbeSteps` restores the exact synthetic sentinel only on anonymous probe steps,
 *      never copies a real token, and the schema binds the sentinel to anon probe steps (drift-guarded vs. core).
 *   5. D2a: the trace plane keeps non-secret query params and caller headers (CSRF-style) verbatim. It drops broker
 *      placeholders the caller never sent and still scrubs exact named secrets. Custody `brokerReqHeaders` stays strict.
 * Synthetic benign fixtures only.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  httpChainReplaySpecSchema,
  isReplaySpecSentinelAuthorization,
  preserveAnonSentinelOnProbeSteps,
  REPLAY_SPEC_SYNTHETIC_SENTINEL_AUTHORIZATION,
  summarizeVerifiedReplaySpec,
} from '../src/replay-spec.ts'
import { isSyntheticSentinelAuthorizationHeader } from '../src/server/core/auth/replay-sentinel-header.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  captureV9ExchangeCustody,
  createV9CorroboratedVerifier,
  executeVerifyCorroborated,
  type HostExchangeCustodyMeta,
} from '../src/server/v9/corroborated-verify.ts'
import { corroboratedVerifyEventParams } from '../src/server/v9/corroborated-verify-helpers.ts'
import { createV9CoverageLedger } from '../src/server/v9/live-seam-helpers.ts'
import type { ScaCorrelationResult } from '../src/server/v9/sca-config-correlator.ts'
import { buildCorroboratedReplaySpec, type ModernSaasCorroborationOutcome } from '../src/server/verify/inline/modern-saas-corroborator.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:48177'
const NOW_MS = Date.UTC(2026, 11, 2, 1, 0, 0)
const SENTINEL = REPLAY_SPEC_SYNTHETIC_SENTINEL_AUTHORIZATION

function scaResult(advisoryId: string, route: string): ScaCorrelationResult {
  const app = 'owner/repo/apps/web', lockfile = `${app}/package-lock.json`
  return {
    appRelPath: app, basePath: '', surfaces: [], counts: { confirmed: 1, plausible: 0, dependencyOnly: 0 }, filesInspected: 2, truncated: false,
    scan: {
      appRelPath: app, repoRoot: '/tmp', lockfiles: [lockfile], appManifests: [`${app}/package.json`], dependencies: [],
      vulnerabilities: [{
        ecosystem: 'npm', packageName: 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0', matchedRange: { introduced: '1.0.0', fixed: '1.5.0' },
        advisoryId, cveIds: [advisoryId], severity: 'high', vulnClass: 'auth_bypass', title: 'Synthetic advisory (test fixture)', lockfile, dev: false, direct: true, source: 'trivy',
      }],
      trivy: { status: 'ok', runs: [] }, warnings: [],
    } as unknown as ScaCorrelationResult['scan'],
    leads: [{
      id: 'lead-0', advisoryId, cveIds: [advisoryId], ecosystem: 'npm', packageName: 'widget-kit', installedVersion: '1.4.0', fixedVersion: '1.5.0',
      severity: 'high', vulnClass: 'auth_bypass', advisoryTitle: 'Synthetic advisory (test fixture)', source: 'trivy', matchStrength: 'confirmed_config_match',
      requiredSurfaces: [], missingSurfaces: [],
      configEvidence: [{ file: lockfile, line: 1, detail: 'pins widget-kit@1.4.0' }, { file: `${app}/src/feature.ts`, line: 3, detail: 'feature enabled' }],
      candidateRoutes: [{ method: 'POST', path: route, purpose: 'export' }], requiredAuthState: 'anon', verificationHint: 'control vs. variant differential', priority: 100,
    }],
  } as unknown as ScaCorrelationResult
}

function harness() {
  const workDir = mkdtempSync(join(tmpdir(), 'kovo-ca-w2-corrob-'))
  const store = new Store(join(workDir, 'data'))
  const project = store.createProject({ requestId: randomUUID(), name: 'ca-w2-corrob', seeds: [ORIGIN], environment: 'local-lab' })
  const run = store.run(store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'corroborated retest seam', capabilityTier: 2 })).id)
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'ca-w2-corrob', 'test')
  const reported: string[] = []
  const coverage = createV9CoverageLedger({ storage: store, recordCoverage: (_r: unknown, c: { status: string }) => { reported.push(c.status) } } as unknown as Parameters<typeof createV9CoverageLedger>[0], run, assignment.id)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const origEvent = store.event.bind(store)
  store.event = ((runId: string, kind: string, message: string, detail?: Record<string, unknown>) => {
    events.push({ kind, detail: detail ?? {} })
    return origEvent(runId, kind, message, detail as never)
  }) as typeof store.event
  const recordedExchanges: RecordedRequestExchange[] = []
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  let ts = NOW_MS
  const exchange = (pathAndQuery: string, status: number, body: string, mediaType: string): string => {
    const saved = store.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [],
      method: 'POST', pathAndQuery, personaHandle: null, status, mediaType, reqHeaders: {}, respHeaders: { 'content-type': mediaType }, body, durationMs: 1, secrets: [],
    })
    ts += 500
    recordedExchanges.push({
      exchangeId: saved.id, origin: ORIGIN, method: 'POST', pathAndQuery, status, mediaType,
      requestHeaders: { 'content-type': 'application/json', accept: 'application/json' }, requestBody: '{"format":"csv"}',
      responseHeaders: { 'content-type': mediaType }, responseBody: body, timestampMs: ts,
    })
    return saved.id
  }
  const confirmedIds: string[] = []
  const verifier = createV9CorroboratedVerifier({
    storage: store, run, assignment, secrets: [], coverage, inScopeOrigins: [ORIGIN], recordedExchanges, exchangeMeta, repoDir: null,
    now: () => NOW_MS, precomputedScaResults: [scaResult('CVE-2026-92001', '/api/widgets/export')], onConfirmed: id => { confirmedIds.push(id) },
  })
  const cleanup = (): void => { store.close(); rmSync(workDir, { recursive: true, force: true }) }
  return { store, run, verifier, exchange, events, confirmedIds, reported, cleanup }
}

describe('CA-W2 D: corroborated replay spec, repeat-call dedup, telemetry', () => {
  it('persists a schema-valid control+probe http_chain with a host-bound kernelCorroboration envelope and dedups repeat calls', async () => {
    const h = harness()
    try {
      const live = h.exchange('/api/widgets/export', 200, '{"ok":true}', 'application/json')
      const neg = h.exchange('/api/widgets/zz-missing', 404, 'Not Found', 'text/plain')
      const req = { kind: 'sca_corroborated_cve' as const, advisoryId: 'CVE-2026-92001', packageName: 'widget-kit', liveExchangeId: live, negativeControlExchangeId: neg, expectedRoutePattern: '/api/widgets/export' }
      const first = await h.verifier(req)
      assert.equal(first.verified, true, `${first.rejectedBy}: ${first.reason}`)
      assert.equal(first.duplicate, undefined)

      const finding = h.store.queryFindings(h.run.id).find(f => f.id === first.findingId)!
      const row = h.store.getReplaySpec(h.run.id, finding.replaySpecId!)
      const parsed = httpChainReplaySpecSchema.safeParse(row.spec)
      assert.equal(parsed.success, true, parsed.success ? '' : parsed.error.issues.map(i => i.message).join('; '))
      const steps = parsed.success ? parsed.data.steps : []
      assert.deepEqual(steps.map(s => s.role), ['control', 'probe'])
      assert.equal(steps[0]!.request.pathAndQuery, '/api/widgets/zz-missing')
      assert.equal(steps[0]!.expectedStatus, 404)
      assert.equal(steps[1]!.request.pathAndQuery, '/api/widgets/export')
      assert.equal(steps[1]!.expectedStatus, 200)
      assert.deepEqual(steps[1]!.request.jsonBody, { format: 'csv' })
      assert.equal(parsed.success && parsed.data.kernelCorroboration?.oracleId, 'sca_corroborated_cve')

      // Export currency: promoted only when bound to the host-written proof column on the same row.
      const bound = summarizeVerifiedReplaySpec(row.spec, { proofKind: row.proofKind, proofRuntime: row.proofRuntime, proofScriptSha256: row.proofScriptSha256 })
      assert.equal(bound.currency, 'kernel_oracle')
      assert.equal(bound.verificationTier, 'runtime')
      assert.equal(summarizeVerifiedReplaySpec(row.spec).currency, 'legacy', 'unbound (spec-authored) envelope must stay legacy')
      assert.equal(summarizeVerifiedReplaySpec(row.spec, { proofScriptSha256: 'f'.repeat(64) }).currency, 'legacy')

      // D5: repeat confirmed calls neither re-count nor re-report.
      const second = await h.verifier(req)
      assert.equal(second.verified, true)
      assert.equal(second.duplicate, true)
      assert.equal(second.findingId, first.findingId)
      assert.deepEqual(h.confirmedIds, [first.findingId])
      assert.equal(h.store.queryFindings(h.run.id).filter(f => f.id === first.findingId).length, 1)

      // Tool executor: no duplicate ctx.confirmed entry / bus publish across repeat calls.
      const confirmed: Array<{ findingId: string }> = [], published: unknown[] = []
      const ctx = {
        deps: { corroboratedVerifier: h.verifier }, resolveHostExchangeId: (id: string) => id, confirmed, allowedOrigins: [ORIGIN],
        bus: { publish: (e: unknown) => { published.push(e) } },
      }
      const asset = { assetId: 'asset-1', invariants: [] }
      const outA = JSON.parse(await executeVerifyCorroborated(ctx as never, asset as never, { tool: 'verify_corroborated', ...req }))
      const outB = JSON.parse(await executeVerifyCorroborated(ctx as never, asset as never, { tool: 'verify_corroborated', ...req }))
      assert.equal(outA.verified, true)
      assert.equal(outB.duplicate, true)
      assert.equal(confirmed.length, 0, 'already-persisted finding is never re-pushed')
      assert.equal(published.length, 0)

      // Telemetry: structured, non-secret call params for deterministic trajectory replay.
      const ev = h.events.filter(e => e.kind === 'v9.option7.corroborated_verify')
      assert.ok(ev.length >= 2)
      assert.deepEqual(ev[0]!.detail.params, {
        kind: 'sca_corroborated_cve', advisoryId: 'CVE-2026-92001', packageName: 'widget-kit', expectedRoutePattern: '/api/widgets/export', method: 'POST', path: '/api/widgets/export',
      })
    } finally { h.cleanup() }
  })

  it('emits signed-url / xff params and builds a schema-valid xff control vs. spoofed-probe spec without credentials or placeholders', () => {
    assert.deepEqual(
      corroboratedVerifyEventParams({ kind: 'signed_url_upload_policy', handlerFile: 'svc/src/routes/upload.ts', handlerSymbol: 'mintUpload', liveExchangeId: 'x1' }, { method: 'post', path: '/api/uploads/sign?draft=1' }),
      { kind: 'signed_url_upload_policy', handlerFile: 'svc/src/routes/upload.ts', handlerSymbol: 'mintUpload', method: 'POST', path: '/api/uploads/sign' },
    )
    assert.deepEqual(corroboratedVerifyEventParams({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ['a', 'b', 'c'], spoofedExchangeId: 'd', spoofedFollowUpExchangeId: 'e', postSpoofControlExchangeId: 'f' }, { method: 'POST', path: '/api/login' }),
      { kind: 'xff_ratelimit_bypass', method: 'POST', path: '/api/login' })

    const base = { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/login', mediaType: 'application/json', timestampMs: NOW_MS, personaPrivilege: 'anon' as const, personaHandle: 'anon' }
    const control = { ...base, exchangeId: 'ex-ctrl', status: 429, requestHeaders: { 'content-type': 'application/json', cookie: '[redacted]', 'x-csrf-token': '[redacted]' }, requestBody: '{"user":"probe-user","pass":"wrong-1"}' }
    const probe = { ...base, exchangeId: 'ex-spoof', status: 401, requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.7', host: '127.0.0.1' }, requestBody: '{"user":"probe-user","pass":"wrong-2"}' }
    const outcome = {
      confirmed: true, oracleId: 'xff_ratelimit_bypass', verdict: { confirmed: true, oracleId: 'xff_ratelimit_bypass', reason: 'ok', rejectedBy: null, missingEvidence: [], evidence: {} },
      exchangeIds: ['ex-ctrl', 'ex-spoof'], origin: ORIGIN, method: 'POST', path: '/api/login', vulnClass: 'xff_ratelimit_bypass', cwe: 'CWE-307',
      category: 'rate_limit_bypass', severity: 'medium', title: 'X-Forwarded-For rate-limit bypass on POST /api/login', replayPair: { control, probe },
    } as unknown as ModernSaasCorroborationOutcome
    const spec = buildCorroboratedReplaySpec(outcome, { receiptSha256: 'a'.repeat(64), confirmedAt: NOW_MS, secrets: [] })
    assert.equal(spec.kind, 'http_chain')
    const steps = spec.kind === 'http_chain' ? spec.steps : []
    assert.deepEqual(steps[0]!.request.headers, { 'content-type': 'application/json' }, 'credential + placeholder headers dropped')
    assert.deepEqual(steps[1]!.request.headers, { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.7' })
    assert.equal(steps[0]!.request.persona, undefined)
    assert.throws(() => buildCorroboratedReplaySpec({ ...outcome, replayPair: undefined }, { receiptSha256: 'a'.repeat(64), confirmedAt: NOW_MS, secrets: [] }))
  })
})

describe('CA-W2 D4: exact anonymous-probe sentinel in persisted replay specs', () => {
  const step = (id: string, role: 'control' | 'probe' | 'setup', extra: Record<string, unknown> = {}) => ({
    id, role, description: `${role} step`,
    request: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/api/admin/stats', followRedirects: false, ...extra } as {
      origin: string; method: 'GET'; pathAndQuery: string; followRedirects: boolean; headers?: Record<string, string>; persona?: string; session?: string
    },
  })
  type StepFixture = ReturnType<typeof step>
  const spec = (steps: StepFixture[]) => ({
    version: 1 as const, kind: 'http_chain' as const, spaCatchallControl: false, origin: ORIGIN, title: 'Auth guard presence-only check',
    category: 'broken-access-control', cwe: 'CWE-287', severity: 'high' as const, severityRationale: 'Header presence bypass.', impact: 'Unauthenticated access.',
    remediation: 'Validate the bearer token.', recheckInstructions: 'Replay control and probe.', steps,
  })

  it('drift guard: replay-spec sentinel predicate matches the core predicate exactly', () => {
    const corpus: Array<[string, string]> = [
      ['Authorization', SENTINEL], ['authorization', 'bearer kovo-invalid-probe'], ['Authorization', 'Bearer\tkovo-invalid-probe'],
      ['Authorization', ' Bearer kovo-invalid-probe'], ['Authorization', 'Bearer kovo-invalid-probe '], ['Authorization', 'Bearer kovo-invalid-probe2'],
      ['Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig'], ['Authorization', 'Basic a292bw=='], ['Cookie', SENTINEL], ['X-Auth', SENTINEL],
      ['Authorization', 'Bearer kovo-invalid-probe\r\nX: y'], ['Authorization', ''],
    ]
    for (const [name, value] of corpus) assert.equal(isReplaySpecSentinelAuthorization(name, value), isSyntheticSentinelAuthorizationHeader(name, value), `${name}: ${JSON.stringify(value)}`)
  })

  it('restores the sentinel only on anonymous probe steps whose recorded credentials are exactly the sentinel', () => {
    const draft = spec([step('control', 'control'), step('hop_1', 'probe', { headers: { accept: 'application/json' } })])
    const out = preserveAnonSentinelOnProbeSteps(draft, new Map([['hop_1', { authorization: SENTINEL, accept: 'application/json' }]]))
    assert.deepEqual(out.steps[1]!.request.headers, { accept: 'application/json', authorization: SENTINEL })
    assert.equal(out.steps[0]!.request.headers, undefined, 'control stays the bare anonymous request')
    assert.equal(httpChainReplaySpecSchema.safeParse(out).success, true)

    // Real tokens, sentinel+cookie, persona hops, and control steps never get the header.
    const cases: Array<[Record<string, string>, StepFixture]> = [
      [{ authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' }, step('hop_1', 'probe')],
      [{ authorization: SENTINEL, cookie: 'sid=abc' }, step('hop_1', 'probe')],
      [{ authorization: SENTINEL }, step('hop_1', 'probe', { persona: 'member-a' })],
      [{ authorization: SENTINEL }, step('hop_1', 'control')],
    ]
    for (const [sent, s] of cases) {
      const unchanged = spec([step('control', 'control'), s])
      assert.equal(preserveAnonSentinelOnProbeSteps(unchanged, new Map([['hop_1', sent]])), unchanged)
    }
  })

  it('schema binds the sentinel to anonymous probe steps and still rejects real Authorization values', () => {
    const ok = (steps: StepFixture[]) => httpChainReplaySpecSchema.safeParse(spec(steps)).success
    assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { Authorization: SENTINEL } })]), true)
    assert.equal(ok([step('control', 'control', { headers: { authorization: SENTINEL } }), step('p', 'probe')]), false, 'not on control')
    assert.equal(ok([step('control', 'control'), step('p', 'probe', { persona: 'member-a', headers: { authorization: SENTINEL } })]), false, 'not with a persona')
    assert.equal(ok([step('control', 'control'), step('p', 'probe', { session: 'ctrl_clean', headers: { authorization: SENTINEL } })]), false, 'not with a session jar')
    assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig' } })]), false)
    assert.equal(ok([step('control', 'control'), step('p', 'probe', { headers: { cookie: 'sid=abc' } })]), false)
  })
})

describe('CA-W2 D2a: v9 trace plane keeps non-secret query/headers verbatim and scrubs exact named secrets', () => {
  const brokerResult = (over: Record<string, unknown> = {}) => ({
    origin: ORIGIN, method: 'POST', pathAndQuery: '/api/reset/confirm?[redacted]&lang=en', personaHandle: 'member-a', status: 200, mediaType: 'application/json',
    reqHeaders: { 'X-CSRF-Token': '[redacted]', 'X-Request-Id': 'rid-1', Authorization: '[redacted]', 'X-Injected-Csrf': '[redacted]' }, bodySha256: 'b'.repeat(64), ...over,
  })
  const secrets = [{ value: 'persona-secret-value-123', placeholder: '[redacted:member-a]' }]

  it('persona hop: overlays caller headers, drops un-sent broker placeholders, keeps raw non-secret query, scrubs named secrets', () => {
    const { recorded, meta } = captureV9ExchangeCustody({
      exchangeId: 'ex-1', usePersona: true, principalId: 'member-a', principalTier: 'low',
      sentRequestHeaders: { 'X-CSRF-Token': 'csrf-abc-123', 'X-Note': 'persona-secret-value-123', authorization: 'Bearer caller-supplied' },
      sentPathAndQuery: '/api/reset/confirm?token=rst-9f8e7d6c5b4a&lang=en&k=persona-secret-value-123', secrets,
      responseBody: '{}', responseHeaders: {}, timestampMs: NOW_MS, brokerResult: brokerResult(),
    })
    assert.equal(recorded.pathAndQuery, '/api/reset/confirm?token=rst-9f8e7d6c5b4a&lang=en&k=[redacted:member-a]')
    assert.equal(recorded.requestHeaders!['x-csrf-token'], 'csrf-abc-123')
    assert.equal(recorded.requestHeaders!['x-note'], '[redacted:member-a]')
    assert.equal(recorded.requestHeaders!['x-request-id'], 'rid-1')
    assert.equal('x-injected-csrf' in recorded.requestHeaders!, false, 'broker-injected placeholder dropped so replay re-injects')
    assert.equal(recorded.requestHeaders!.authorization, '[redacted]', 'persona-owned credential never taken from the caller')
    assert.equal(recorded.persona, 'member-a')
    // Custody plane stays strictly broker-observed.
    assert.deepEqual(meta.brokerReqHeaders, { 'x-csrf-token': '[redacted]', 'x-request-id': 'rid-1', authorization: '[redacted]', 'x-injected-csrf': '[redacted]' })
  })

  it('anon hop keeps the exact sentinel; legacy callers without sentPathAndQuery keep the broker path', () => {
    const { recorded } = captureV9ExchangeCustody({
      exchangeId: 'ex-2', usePersona: false, sentRequestHeaders: { Authorization: SENTINEL },
      responseBody: '{}', responseHeaders: {}, timestampMs: NOW_MS, brokerResult: brokerResult({ personaHandle: null, reqHeaders: { authorization: SENTINEL } }),
    })
    assert.equal(recorded.requestHeaders!.authorization, SENTINEL)
    assert.equal(recorded.pathAndQuery, '/api/reset/confirm?[redacted]&lang=en')
    assert.equal(recorded.persona, undefined)
  })
})
