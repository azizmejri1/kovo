/**
 * Agent trace capture, browser/worker pool lifecycle, and SSE streaming suite.
 *
 * Consolidates former per-ticket v5/t1 files (agentic trace store/metrics, Tier-1 ScopedBrowser pooled
 * grants, run-deletion drain safety and warm-pool ownership labels, SSE stream cancellation). Each former
 * file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { computeTraceMetrics, evaluateTraceGate, formatMetricsTable, main } from '../scripts/trace-metrics.ts'
import type { TraceMetrics } from '../scripts/trace-metrics.ts'
import { eventsResponse } from '../src/routes/api.runs.$runId.events.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike, PlaywrightCdpSession } from '../src/server/boundary/browser/scoped-browser.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  commitFinalReport,
  drainPendingOob,
  isDeletedRunRaceError,
  isOobDrainActive,
  scheduleFinalReport,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import type {
  FinalizeHost,
  FinalizeStore,
  OobDrainRelay,
  OobDrainResult,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import {
  createAgentTrace,
  maxTraceEventBytes,
  maxTracePreviewBytes,
  readBlob,
  readTrace,
  SecretRegistry,
  sha256Hex,
} from '../src/server/runtime/agent/agent-trace.ts'
import type {
  AgentTrace,
  LifecycleEvent,
  PlannerDecisionEvent,
  ToolResultEvent,
  TraceManifestInput,
  TurnEvent,
} from '../src/server/runtime/agent/agent-trace.ts'
import {
  isOwnerPidAlive,
  LinuxWorkerBackend,
  WarmWorkerPool,
  WORKER_OWNER_PID_LABEL,
  WORKER_POOL_INSTANCE_LABEL,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import { deleteRunWithActiveGuard, store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v5-agent-trace.test.ts.
describe('agentic trace capture and metrics', () => {
  /**
   * Kovo v5.1 — agentic trace capture + metrics contract suite.
   *
   * Covers the trace store layout, content-addressed blob dedupe, deterministic redaction,
   * event schema round-trip, 4 KiB preview bounds, best-effort failure, and the nine metrics
   * (including `--gate` pass/fail). No app/route literals, no network, no new dependencies.
   */

  const cookieSecret = 'COOKIE_SECRET_ABC123XYZ'
  const jwtSecret = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwZXJzb25hIn0.signaturevalue'
  const canarySecret = 'CANARY_TOKEN_9f8e7d6c'
  const rawCookieHeader = 'rawcookieval123456'
  const rawBearer = 'zzzzzzzzzzzzzzzz'

  function tempDir(t: { after: (fn: () => void) => void }, prefix = 'kovo-v5-trace-'): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeTrace(
    t: { after: (fn: () => void) => void },
    manifest: TraceManifestInput = {},
    secrets?: SecretRegistry,
    now?: () => number,
  ): { dir: string; trace: AgentTrace } {
    const dir = tempDir(t)
    const trace = createAgentTrace({
      dir,
      secrets,
      now,
      manifest: {
        gitSha: 'test-sha',
        app: 'unit-app',
        seed: 42,
        mode: 'agentic',
        model: 'unit-model',
        ...manifest,
      },
    })
    return { dir, trace }
  }

  function walkFiles(dir: string): string[] {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walkFiles(path))
      else if (entry.isFile()) out.push(path)
    }
    return out
  }

  function readEventsText(dir: string): string {
    return readFileSync(join(dir, 'events.jsonl'), 'utf8')
  }

  function readEventObjects(dir: string): Array<Record<string, unknown>> {
    return readEventsText(dir)
      .split('\n')
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as Record<string, unknown>)
  }

  test('blobs are content-addressed and deduped across manifest and repeated prompt prefixes', (t) => {
    const shared = `SYSTEM-PROMPT-${'segment-'.repeat(600)}`
    const { dir, trace } = makeTrace(t, { systemPrompt: shared, toolSchema: '{"tools":["probe_http"]}' })
    const base = {
      runId: 'run-1',
      assignmentId: 'a1',
      specialistProfile: 'probe',
      turnIdx: 1,
      promptPrefix: shared,
    }
    trace.recordTurn({ ...base, deltaMessages: 'first turn' })
    trace.recordTurn({ ...base, turnIdx: 2, deltaMessages: 'second turn' })
    const summary = trace.closeTrace()

    const blobs = readdirSync(join(dir, 'blobs'))
    assert.equal(blobs.length, 2, 'system prompt + tool schema only; repeated prefix deduped')
    assert.equal(summary.blobs, 2)
    assert.equal(readBlob(dir, sha256Hex(shared)), shared)
    assert.equal(readBlob(dir, sha256Hex('{"tools":["probe_http"]}')), '{"tools":["probe_http"]}')
    assert.ok(summary.bytes > 0)
    assert.ok(existsSync(join(dir, 'manifest.json')))
    assert.equal(statSync(dir).mode & 0o777, 0o700, 'trace dir is 0700')
    assert.equal(statSync(join(dir, 'blobs')).mode & 0o777, 0o700, 'blob dir is 0700')
    assert.equal(statSync(join(dir, 'events.jsonl')).mode & 0o777, 0o600, 'events are 0600')
    assert.equal(statSync(join(dir, 'manifest.json')).mode & 0o777, 0o600, 'manifest is 0600')
    assert.equal(statSync(join(dir, 'blobs', blobs[0] ?? '')).mode & 0o777, 0o600, 'blobs are 0600')
  })

  test('redaction replaces registered secrets, bearer/cookie/api-key patterns, and never leaks values', (t) => {
    const secrets = new SecretRegistry()
    assert.equal(secrets.register('persona_a', 'cookie', cookieSecret), '<<SECRET:persona_a:cookie>>')
    assert.equal(secrets.register('persona_b', 'jwt', jwtSecret), '<<SECRET:persona_b:jwt>>')
    assert.equal(secrets.register('canary', 'c_19', canarySecret), '<<CANARY:c_19>>')
    assert.equal(secrets.register('too-short', 'x', 'abc'), null, 'values under 4 chars are ignored')

    const { dir, trace } = makeTrace(t, { systemPrompt: `auth cookie ${cookieSecret}` }, secrets)
    trace.recordTurn({
      runId: 'run-1',
      assignmentId: 'a1',
      specialistProfile: 'auth',
      turnIdx: 1,
      promptPrefix: `prefix ${cookieSecret}`,
      deltaMessages: [
        `cookie=${cookieSecret}`,
        `Authorization: Bearer ${jwtSecret}`,
        `canary=${canarySecret}`,
        `Authorization: Bearer ${rawBearer}`,
        `Cookie: sid=${rawCookieHeader}`,
        'api_key=sk-live-abcdefghijklmnop',
      ].join('\n'),
      outputText: `leaked ${cookieSecret}`,
    })
    trace.closeTrace()

    const eventsText = readEventsText(dir)
    assert.ok(eventsText.includes('<<SECRET:persona_a:cookie>>'))
    assert.ok(eventsText.includes('<<SECRET:persona_b:jwt>>'))
    assert.ok(eventsText.includes('<<CANARY:c_19>>'))
    assert.ok(eventsText.includes('<<SECRET:generic:bearer>>'))
    assert.ok(eventsText.includes('<<SECRET:generic:cookie>>'))
    assert.ok(eventsText.includes('<<SECRET:generic:api_key>>'))

    const rawValues = [cookieSecret, jwtSecret, canarySecret, rawCookieHeader, rawBearer, 'sk-live-abcdefghijklmnop']
    for (const path of walkFiles(dir)) {
      const buf = readFileSync(path)
      const text = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b
        ? readBlob(join(dir, 'blobs'), basename(path)) ?? ''
        : buf.toString('utf8')
      for (const raw of rawValues) {
        assert.equal(text.includes(raw), false, `raw secret leaked into ${path}`)
      }
    }

    // The registry itself must not serialize secret values.
    assert.equal(JSON.stringify(secrets).includes(cookieSecret), false)
    assert.equal(JSON.stringify(trace).includes(cookieSecret), false)
  })

  test('placeholders are deterministic across registries and traces', (t) => {
    const first = new SecretRegistry()
    const second = new SecretRegistry()
    first.register('persona_a', 'cookie', cookieSecret)
    second.register('persona_a', 'cookie', cookieSecret)
    assert.equal(first.redact(`x=${cookieSecret}`), second.redact(`x=${cookieSecret}`))
    assert.equal(first.redact(cookieSecret), '<<SECRET:persona_a:cookie>>')

    const traceA = makeTrace(t, {}, first, () => 1_000)
    traceA.trace.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
      deltaMessages: cookieSecret,
    })
    traceA.trace.closeTrace()

    const traceB = makeTrace(t, {}, second, () => 1_000)
    traceB.trace.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
      deltaMessages: cookieSecret,
    })
    traceB.trace.closeTrace()

    assert.equal(readEventsText(traceA.dir), readEventsText(traceB.dir))
  })

  test('all four event types round-trip with the documented schema', (t) => {
    const { dir, trace } = makeTrace(t, {
      systemPrompt: 'system',
      toolSchema: 'tools',
      modelParams: { temperature: 0.2, thinkingLevel: 'high', maxTokens: 4096, protocol: 'responses' },
    })
    trace.recordTurn({
      runId: 'run-1',
      assignmentId: 'a1',
      specialistProfile: 'sqli',
      turnIdx: 1,
      promptPrefix: 'prefix',
      deltaMessages: 'hello',
      ttftMs: 120,
      latencyMs: 900,
      usage: { input: 100, cachedInput: 20, output: 30, reasoning: 5, costUsd: 0.001 },
      stopReason: 'tool_calls',
      outputText: 'out',
      toolCalls: [{ callId: 'c1', name: 'probe_http', args: { path: '/x' } }],
    })
    trace.recordToolResult({
      assignmentId: 'a1',
      turnIdx: 1,
      callId: 'c1',
      name: 'probe_http',
      durationMs: 42,
      ok: true,
      summaryJson: { status: 200 },
      exchangeIds: ['e1'],
      factIds: ['f1'],
      findingIds: ['v1'],
      verifierFeedback: { accepted: true },
      httpRequests: 3,
    })
    trace.recordPlannerDecision({
      roundIdx: 2,
      inputStateHash: 'abc',
      factsCount: 5,
      detLeadsCount: 2,
      alreadyConfirmedCount: 1,
      spawnedSteps: 3,
      k6DryStreak: 0,
      dynamicStepBudget: 8,
      durationMs: 1500,
      costUsd: 0.02,
    })
    trace.recordLifecycle('lane_start', { lane: 'probe', persona: 'a' })
    const summary = trace.closeTrace()

    const read = readTrace(dir)
    assert.deepEqual(read.issues, [])
    assert.equal(read.manifest?.traceSchemaVersion, 1)
    assert.equal(read.manifest?.app, 'unit-app')
    assert.equal(read.manifest?.seed, 42)
    assert.equal(read.manifest?.systemPromptHash, sha256Hex('system'))
    assert.equal(read.manifest?.toolSchemaHash, sha256Hex('tools'))
    assert.equal(read.manifest?.modelParams.protocol, 'responses')
    assert.ok(read.manifest?.endedAtMs)
    assert.equal(read.events.length, 4)
    assert.deepEqual(read.events.map((event) => event.seq), [1, 2, 3, 4])
    assert.equal(summary.events, 4)

    const turn = read.events[0]
    assert.equal(turn?.type, 'turn')
    if (!turn || turn.type !== 'turn') throw new Error('expected turn event')
    const turnEvent: TurnEvent = turn
    assert.equal(turnEvent.promptPrefixHash, sha256Hex('prefix'))
    assert.equal(turnEvent.deltaMessages?.inline, 'hello')
    assert.equal(turnEvent.modelParams.temperature, 0.2)
    assert.equal(turnEvent.usage.cachedInput, 20)
    assert.equal(turnEvent.toolCalls[0]?.name, 'probe_http')

    const tool = read.events[1]
    assert.equal(tool?.type, 'tool_result')
    if (!tool || tool.type !== 'tool_result') throw new Error('expected tool_result event')
    const toolEvent: ToolResultEvent = tool
    assert.equal(toolEvent.ok, true)
    assert.equal(toolEvent.httpRequests, 3)
    assert.deepEqual(toolEvent.factIds, ['f1'])
    assert.equal(toolEvent.summaryJson?.inline, '{"status":200}')

    const planner = read.events[2]
    assert.equal(planner?.type, 'planner_decision')
    if (!planner || planner.type !== 'planner_decision') throw new Error('expected planner event')
    const plannerEvent: PlannerDecisionEvent = planner
    assert.equal(plannerEvent.roundIdx, 2)
    assert.equal(plannerEvent.dynamicStepBudget, 8)

    const lifecycle = read.events[3]
    assert.equal(lifecycle?.type, 'lifecycle')
    if (!lifecycle || lifecycle.type !== 'lifecycle') throw new Error('expected lifecycle event')
    const lifecycleEvent: LifecycleEvent = lifecycle
    assert.equal(lifecycleEvent.kind, 'lane_start')
    assert.equal(lifecycleEvent.payload.lane, 'probe')
  })

  test('large bodies are hash-only with a bounded ≤4 KiB preview', (t) => {
    const huge = 'X'.repeat(20_000)
    const { dir, trace } = makeTrace(t)
    trace.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
      deltaMessages: huge,
      toolCalls: [{ callId: 'c1', name: 'probe_http', args: { body: huge } }],
    })
    trace.recordToolResult({
      assignmentId: 'a',
      turnIdx: 1,
      callId: 'c1',
      name: 'probe_http',
      summaryJson: { body: huge },
    })
    trace.closeTrace()

    const [turn, tool] = readEventObjects(dir)
    const delta = turn?.deltaMessages as { inline?: string; sha256?: string; bytes: number; truncated: boolean }
    assert.equal(delta.truncated, true)
    assert.equal(delta.sha256, sha256Hex(huge))
    assert.ok(delta.bytes > maxTracePreviewBytes)
    assert.ok(Buffer.byteLength(delta.inline ?? '', 'utf8') <= maxTracePreviewBytes)
    assert.ok((delta.inline ?? '').endsWith('…[truncated]'))

    const toolCalls = turn?.toolCalls as Array<{ args?: { inline?: string; truncated: boolean } }>
    assert.equal(toolCalls[0]?.args?.truncated, true)
    assert.ok(Buffer.byteLength(toolCalls[0]?.args?.inline ?? '', 'utf8') <= maxTracePreviewBytes)

    const summary = tool?.summaryJson as { inline?: string; truncated: boolean }
    assert.equal(summary.truncated, true)
    assert.ok(Buffer.byteLength(summary.inline ?? '', 'utf8') <= maxTracePreviewBytes)
  })

  test('tool-call lists and event lines stay bounded', (t) => {
    const huge = 'Y'.repeat(8_000)
    const { dir, trace } = makeTrace(t)
    trace.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
      deltaMessages: huge,
      toolCalls: Array.from({ length: 40 }, (_, index) => ({
        callId: `c${index}`,
        name: 'probe_http',
        args: { body: huge },
      })),
    })
    trace.closeTrace()
    const [event] = readEventObjects(dir)
    const toolCalls = event?.toolCalls as Array<{ args?: { inline?: string } }>
    assert.equal(toolCalls.length, 16, 'tool call count is capped')
    for (const call of toolCalls) {
      assert.ok(Buffer.byteLength(call.args?.inline ?? '', 'utf8') <= maxTracePreviewBytes)
    }
    for (const line of readEventsText(dir).split('\n').filter((entry) => entry.trim())) {
      assert.ok(Buffer.byteLength(line, 'utf8') <= maxTraceEventBytes, 'event line is bounded')
    }
  })

  test('best-effort: unopenable or vanishing trace dirs never throw', (t) => {
    const dir = tempDir(t)
    const blocked = join(dir, 'blocked')
    writeFileSync(blocked, 'not a directory')

    const warnings: string[] = []
    const originalWarn = console.warn
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(' '))
    }
    t.after(() => {
      console.warn = originalWarn
    })

    const disabled = createAgentTrace({ dir: blocked, manifest: { app: 'unit' } })
    assert.equal(disabled.enabled, false)
    assert.doesNotThrow(() => disabled.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
    }))
    assert.doesNotThrow(() => disabled.recordToolResult({ assignmentId: 'a', turnIdx: 1, callId: 'c', name: 'n' }))
    assert.doesNotThrow(() => disabled.recordPlannerDecision({ roundIdx: 1, inputStateHash: 'h' }))
    assert.doesNotThrow(() => disabled.recordLifecycle('checkpoint', {}))
    assert.equal(disabled.closeTrace().bytes, 0)

    const liveDir = join(dir, 'live')
    const live = createAgentTrace({ dir: liveDir, manifest: { gitSha: 'test-sha', app: 'unit' } })
    assert.equal(live.enabled, true)
    rmSync(liveDir, { recursive: true, force: true })
    assert.doesNotThrow(() => live.recordTurn({
      runId: 'r',
      assignmentId: 'a',
      specialistProfile: 'p',
      turnIdx: 1,
      deltaMessages: 'x',
    }))
    assert.doesNotThrow(() => live.closeTrace())
    assert.ok(warnings.length >= 1, 'write failure is logged')
  })

  // Unambiguous prompt-text marker: a short value like 'd1' collides with random
  // mkdtemp path characters that the CLI legitimately prints in its JSON output.
  const SYNTHETIC_PROMPT_DELTA = 'SYNTHETIC_PROMPT_DELTA_ONE_NEVER_LOG'

  function buildSyntheticTrace(
    t: { after: (fn: () => void) => void },
  ): { dir: string; metrics: TraceMetrics; base: number } {
    const base = 1_700_000_000_000
    let clock = base
    const dir = tempDir(t, 'kovo-v5-trace-metrics-')
    const trace = createAgentTrace({
      dir,
      now: () => clock,
      manifest: {
        gitSha: 'test-sha',
        app: 'synthetic',
        seed: 7,
        mode: 'agentic',
        model: 'synthetic-model',
        startedAtMs: base,
      },
    })

    clock = base + 1_000
    trace.recordTurn({
      runId: 'r1',
      assignmentId: 'A1',
      specialistProfile: 'sqli',
      turnIdx: 1,
      promptPrefix: 'p1',
      deltaMessages: SYNTHETIC_PROMPT_DELTA,
      usage: { input: 1000, costUsd: 0.01 },
      toolCalls: [{ callId: 'c1', name: 'probe_http' }],
    })
    clock = base + 2_000
    trace.recordToolResult({
      assignmentId: 'A1',
      turnIdx: 1,
      callId: 'c1',
      name: 'probe_http',
      factIds: ['f1', 'f2', 'f3'],
      httpRequests: 5,
    })
    clock = base + 3_000
    trace.recordToolResult({
      assignmentId: 'A1',
      turnIdx: 1,
      callId: 'c2',
      name: 'fetch_doc',
      factIds: ['f4'],
      httpRequests: 5,
    })
    clock = base + 4_000
    trace.recordTurn({
      runId: 'r1',
      assignmentId: 'A1',
      specialistProfile: 'sqli',
      turnIdx: 2,
      deltaMessages: 'd2',
      usage: { input: 1500, costUsd: 0.01 },
      toolCalls: [],
    })
    clock = base + 5_000
    trace.recordTurn({
      runId: 'r1',
      assignmentId: 'A2',
      specialistProfile: 'xss',
      turnIdx: 1,
      deltaMessages: 'd3',
      usage: { input: 2000, costUsd: 0.01 },
      toolCalls: [{ callId: 'c3', name: 'probe_http' }],
    })
    clock = base + 6_000
    trace.recordToolResult({
      assignmentId: 'A2',
      turnIdx: 1,
      callId: 'c3',
      name: 'probe_http',
      factIds: ['f1'],
      httpRequests: 0,
    })
    clock = base + 7_000
    trace.recordToolResult({
      assignmentId: 'A2',
      turnIdx: 1,
      callId: 'c4',
      name: 'fetch_doc',
      factIds: ['f4'],
      httpRequests: 0,
    })
    clock = base + 8_000
    trace.recordTurn({
      runId: 'r1',
      assignmentId: 'A2',
      specialistProfile: 'xss',
      turnIdx: 2,
      deltaMessages: 'd4',
      usage: { input: 2500, costUsd: 0.01 },
      toolCalls: [],
    })
    clock = base + 9_000
    trace.recordPlannerDecision({
      roundIdx: 1,
      inputStateHash: 'state',
      factsCount: 4,
      detLeadsCount: 2,
      alreadyConfirmedCount: 0,
      spawnedSteps: 2,
      k6DryStreak: 0,
      dynamicStepBudget: 6,
      durationMs: 500,
      costUsd: 0.02,
    })
    for (let index = 0; index < 10; index += 1) {
      clock = base + 10_000 + index
      trace.recordLifecycle('verdict', {
        status: 'confirmed',
        findingId: `v${index + 1}`,
        vulnClass: 'sqli',
      })
    }
    clock = base + 60_000
    trace.closeTrace()

    const computed = computeTraceMetrics(dir, { confirmed: 8 })
    return { dir, metrics: computed.metrics, base }
  }

  test('metrics math matches a synthetic trace with known counts', (t) => {
    const { metrics, base } = buildSyntheticTrace(t)

    assert.equal(metrics.confirmed, 10)
    assert.equal(metrics.decoyFalsePositives, 0)
    assert.equal(metrics.precision, 1)
    assert.equal(metrics.deltaConfirmed, 2)
    assert.equal(metrics.timeToFirstProbeMs, 2_000)
    assert.equal(metrics.assignmentsPer10Min, 20)
    assert.equal(metrics.signalToSpecConversion, 0.75)
    assert.equal(metrics.wastedTurnRatio, 0.5)
    assert.equal(metrics.batchingEfficiency, 2.5)
    assert.equal(metrics.contextGrowthSlope, 500)
    assert.equal(metrics.totals.costUsd, 0.06)
    assert.equal(metrics.costPerAdditiveConfirmedUsd, 0.03)
    assert.equal(metrics.totals.signals, 4)
    assert.equal(metrics.totals.probedSignals, 3)
    assert.equal(metrics.totals.spanMs, 60_000)

    const findingIds = Array.from({ length: 8 }, (_, index) => `v${index + 1}`)
    assert.equal(computeTraceMetrics(metrics.traceDir, { confirmedFindingIds: findingIds }).metrics.deltaConfirmed, 2)
    assert.equal(computeTraceMetrics(metrics.traceDir, { confirmedByClass: { sqli: 7 } }).metrics.deltaConfirmed, 3)
    assert.equal(computeTraceMetrics(metrics.traceDir).metrics.deltaConfirmed, null)

    const table = formatMetricsTable(metrics, evaluateTraceGate(metrics))
    assert.ok(table.includes('signal→spec conversion'))
    assert.ok(table.includes('gate'))
    assert.ok(!table.includes(SYNTHETIC_PROMPT_DELTA), 'table never dumps prompt/body text')
    assert.ok(!table.includes('f1'), 'table never dumps fact IDs')

    // Sanity: the manifest start is what time-to-first-probe is measured from.
    assert.equal(readTrace(metrics.traceDir).manifest?.startedAtMs, base)
  })

  test('--gate passes the synthetic trace and fails on precision, decoy, or throughput', (t) => {
    const { metrics } = buildSyntheticTrace(t)
    const pass = evaluateTraceGate(metrics)
    assert.deepEqual(pass, { precisionOk: true, decoyOk: true, throughputOk: true, pass: true })

    const base: TraceMetrics = {
      ...metrics,
      confirmed: 19,
      precision: 0.95,
      decoyFalsePositives: 0,
      signalToSpecConversion: 1,
      assignmentsPer10Min: 20,
    }
    assert.equal(evaluateTraceGate(base).pass, true, '95% precision is the inclusive boundary')
    assert.equal(evaluateTraceGate({ ...base, precision: 18 / 19 }).pass, false, 'below 95% fails')
    assert.equal(evaluateTraceGate({ ...base, decoyFalsePositives: 1 }).pass, false, 'any decoy FP fails')
    assert.equal(
      evaluateTraceGate({ ...base, signalToSpecConversion: 0.75, assignmentsPer10Min: 1 }).pass,
      false,
      'low signal→spec and low throughput fails',
    )
    assert.equal(
      evaluateTraceGate({ ...base, signalToSpecConversion: 0.9, assignmentsPer10Min: 1 }).pass,
      true,
      'high signal→spec covers low throughput',
    )
    assert.equal(
      evaluateTraceGate({ ...base, signalToSpecConversion: 0.2, assignmentsPer10Min: 15 }).pass,
      true,
      '15 assignments/10 min covers low signal→spec',
    )

    // End-to-end: a decoy verdict and a verifier false positive both trip the gate.
    const decoyDir = tempDir(t, 'kovo-v5-trace-gate-')
    const decoyTrace = createAgentTrace({
      dir: decoyDir,
      manifest: { gitSha: 'test-sha', app: 'gate', startedAtMs: 1_000 },
    })
    decoyTrace.recordLifecycle('verdict', { status: 'confirmed', findingId: 'real', vulnClass: 'sqli' })
    decoyTrace.recordLifecycle('verdict', { status: 'confirmed', findingId: 'fake', vulnClass: 'sqli', decoy: true })
    decoyTrace.recordToolResult({
      assignmentId: 'a',
      turnIdx: 1,
      callId: 'c1',
      name: 'probe_http',
      verifierFeedback: { falsePositive: true },
    })
    decoyTrace.closeTrace()
    const decoyMetrics = computeTraceMetrics(decoyDir).metrics
    assert.equal(decoyMetrics.decoyFalsePositives, 1)
    assert.ok(decoyMetrics.precision < 0.95)
    assert.equal(evaluateTraceGate(decoyMetrics).pass, false)

    const logs: string[] = []
    const originalLog = console.log
    console.log = (...args: unknown[]) => {
      logs.push(args.map(String).join(' '))
    }
    t.after(() => {
      console.log = originalLog
    })
    assert.equal(main(['--trace', metrics.traceDir, '--gate']), 0, '--gate exit 0 on pass')
    assert.equal(main(['--trace', decoyDir, '--gate']), 1, '--gate exit 1 on fail')
    assert.equal(main(['--trace', decoyDir]), 0, 'no --gate always exits 0 on a readable trace')
    assert.equal(main(['--trace', metrics.traceDir, '--control-confirmed', '8', '--json']), 0)
    const parsed = JSON.parse(logs.at(-1) ?? '{}') as {
      metrics?: { deltaConfirmed?: number }
      gate?: { pass?: boolean }
    }
    assert.equal(parsed.metrics?.deltaConfirmed, 2)
    assert.equal(parsed.gate?.pass, true)
    assert.ok(!logs.join('\n').includes(SYNTHETIC_PROMPT_DELTA), 'CLI output never dumps prompt text')
  })

  test('sub-minute traces clamp assignments/10 min instead of extrapolating', (t) => {
    const { dir, trace } = makeTrace(t, { startedAtMs: 1_000 }, undefined, () => 2_000)
    trace.recordTurn({
      runId: 'r',
      assignmentId: 'a1',
      specialistProfile: 'p',
      turnIdx: 1,
      usage: { input: 100 },
      toolCalls: [{ callId: 'c1', name: 'probe_http' }],
    })
    trace.closeTrace()
    const metrics = computeTraceMetrics(dir).metrics
    assert.equal(metrics.assignmentsPer10Min, 10)
  })
})

// Consolidated from tests/t1-browser-pool-warm.test.ts.
describe('browser pool grants and warm-pool ownership', () => {
  /**
   * Tier 1 regression tests for CLAUDE_AUDIT H-24, H-30, and H-31:
   *   - H-24: ScopedBrowser pooled context binds a mutable per-checkout activeGrant (HTTP + WS).
   *   - H-30: Deleting a run mid-OOB-drain or mid-finalize never emits an unhandled rejection,
   *           while genuine unexpected storage bugs are not swallowed.
   *   - H-31: Warm-pool & worker containers carry kovo.owner_pid + kovo.pool_instance labels and
   *           removeStaleCreated()/removeInactive() never reap containers owned by a live PID.
   */

  // ============================================================================
  // H-24: ScopedBrowser pooled context mutable per-checkout activeGrant
  // ============================================================================

  type FakeRequestSpec = {
    url: string
    method?: string
    resourceType?: string
    body?: string | null
    headers?: Record<string, string>
  }

  class FakeCdp implements PlaywrightCdpSession {
    async send(): Promise<unknown> { return undefined }
    on(): void { /* no-op */ }
    async detach(): Promise<void> { /* no-op */ }
  }

  class FakeWebSocketRoute {
    readonly targetUrl: string
    closedWith: { code?: number; reason?: string } | null = null
    connected = false
    constructor(url: string) { this.targetUrl = url }
    url(): string { return this.targetUrl }
    async close(options?: { code?: number; reason?: string }): Promise<void> {
      this.closedWith = options ?? {}
    }
    async connectToServer(): Promise<void> {
      this.connected = true
    }
  }

  class FakeRoute {
    private readonly spec: FakeRequestSpec
    private readonly context: FakeContext
    constructor(spec: FakeRequestSpec, context: FakeContext) {
      this.spec = spec
      this.context = context
    }
    request() {
      return {
        url: () => this.spec.url,
        method: () => this.spec.method ?? 'GET',
        headers: () => this.spec.headers ?? {},
        postData: () => this.spec.body ?? null,
        resourceType: () => this.spec.resourceType ?? 'document',
      }
    }
    async abort(errorCode?: string): Promise<void> {
      this.context.aborted.push({ url: this.spec.url, errorCode: errorCode ?? null })
    }
    async fulfill(response: { status?: number; contentType?: string; body?: string | Buffer }): Promise<void> {
      this.context.fulfilled.push({ url: this.spec.url, status: response.status })
    }
  }

  class FakePage {
    urlValue = 'about:blank'
    private readonly context: FakeContext
    private readonly onGoto?: (ctx: FakeContext, url: string) => Promise<void> | void
    constructor(context: FakeContext, onGoto?: (ctx: FakeContext, url: string) => Promise<void> | void) {
      this.context = context
      this.onGoto = onGoto
    }
    on(): void { /* no-op */ }
    async goto(url: string): Promise<{ status(): number }> {
      this.urlValue = url
      // Like Chromium, `about:blank` (lease-release blanking) issues no routed request or WS upgrade.
      if (url === 'about:blank') return { status: () => 0 }
      if (this.context.routeHandler) {
        await this.context.routeHandler(new FakeRoute({ url, method: 'GET', resourceType: 'document' }, this.context))
      }
      if (this.onGoto) await this.onGoto(this.context, url)
      const lastFulfilled = this.context.fulfilled.at(-1)
      const status = lastFulfilled && lastFulfilled.url === url ? (lastFulfilled.status ?? 200) : 0
      return { status: () => status }
    }
    async waitForTimeout(): Promise<void> { /* no-op */ }
    async waitForLoadState(): Promise<void> { /* no-op */ }
    url(): string { return this.urlValue }
    async title(): Promise<string> { return 'h24-fixture' }
    async evaluate<T>(fn: (...args: unknown[]) => T): Promise<T> {
      const src = fn.toString()
      if (src.includes('MutationObserver')) return undefined as T
      return {
        domHtml: '<html><body>ok</body></html>',
        links: [],
        forms: [],
        cookieNames: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        postMessageListeners: {
          count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false,
        },
      } as T
    }
    async close(): Promise<void> { /* no-op */ }
  }

  class FakeContext {
    readonly fulfilled: Array<{ url: string; status?: number }> = []
    readonly aborted: Array<{ url: string; errorCode: string | null }> = []
    routeHandler: ((route: FakeRoute) => Promise<void> | void) | null = null
    wsHandler: ((ws: FakeWebSocketRoute) => Promise<void> | void) | null = null
    private readonly onGoto?: (ctx: FakeContext, url: string) => Promise<void> | void
    constructor(onGoto?: (ctx: FakeContext, url: string) => Promise<void> | void) {
      this.onGoto = onGoto
    }
    async addInitScript(): Promise<void> { /* no-op */ }
    async addCookies(): Promise<void> { /* no-op */ }
    async route(_pattern: string, handler: (route: FakeRoute) => Promise<void> | void): Promise<void> {
      this.routeHandler = handler
    }
    async routeWebSocket(_pattern: string, handler: (ws: FakeWebSocketRoute) => Promise<void> | void): Promise<void> {
      this.wsHandler = handler
    }
    async newPage(): Promise<FakePage> { return new FakePage(this, this.onGoto) }
    async newCDPSession(): Promise<FakeCdp> { return new FakeCdp() }
    async close(): Promise<void> { /* no-op */ }
  }

  class FakeBrowser {
    readonly contexts: FakeContext[] = []
    onGoto?: (ctx: FakeContext, url: string) => Promise<void> | void
    async newContext(): Promise<FakeContext> {
      const ctx = new FakeContext((c, u) => this.onGoto?.(c, u))
      this.contexts.push(ctx)
      return ctx
    }
    async close(): Promise<void> { /* no-op */ }
    asPlaywright(): PlaywrightBrowserLike { return this as unknown as PlaywrightBrowserLike }
  }

  function fakeExchange(req: BrokerHttpRequest): BrokerExchangeResult {
    return {
      origin: req.origin,
      finalOrigin: req.origin,
      redirectOrigins: [req.origin],
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
      status: 200,
      mediaType: 'text/html',
      reqHeaders: {},
      respHeaders: {},
      setCookies: [],
      bodyPreview: '',
      body: '<html><body>ok</body></html>',
      bodySha256: '0'.repeat(64),
      bodyBytes: 26,
      bodyTruncated: false,
      durationMs: 1,
      observation: { source: 'fixture response' },
    } as unknown as BrokerExchangeResult
  }

  describe('H-24: pooled browser context activeGrant lifecycle', () => {
    test('reused pooled context switches to Assignment 2 grant after Assignment 1 grant is revoked (HTTP + WS)', async (t: TestContext) => {
      const originA = 'https://app-a.fixture.test'
      const originB = 'https://app-b.fixture.test'

      let grant1Revoked = false
      const seenGrants: Array<{ path: string; grantId: string }> = []
      const grant1Checks: string[] = []
      const grant2Checks: string[] = []

      const grant1 = Object.assign(
        makeLabGrant(originA, {
          tier: 3,
          allowLocalLab: false,
          canRead: (o: string) => {
            grant1Checks.push(o)
            return !grant1Revoked && o === originA
          },
        }),
        { __grantId: 'grant-1' },
      )
      const grant2 = Object.assign(
        makeLabGrant(originB, {
          tier: 3,
          allowLocalLab: false,
          canRead: (o: string) => {
            grant2Checks.push(o)
            return o === originB || o === originA
          },
        }),
        { __grantId: 'grant-2' },
      )

      const broker = {
        executeHttp: async (req: BrokerHttpRequest, grant: Grant) => {
          const gid = (grant as Grant & { __grantId?: string }).__grantId ?? 'unknown'
          seenGrants.push({ path: req.pathAndQuery, grantId: gid })
          if (gid === 'grant-1' && grant1Revoked) {
            throw new BrokerDenied('Stale grant-1 was revoked after Assignment 1')
          }
          return fakeExchange(req)
        },
        sessionCookiesForBrowser: () => [],
        getRegisteredSecrets: () => [],
        getStorage: () => undefined,
      } as unknown as RequestBroker

      const fake = new FakeBrowser()
      const wsResults: Array<{ phase: string; connected: boolean; closedCode?: number }> = []
      fake.onGoto = async (ctx, url) => {
        if (!ctx.wsHandler) return
        const wsUrl = url.includes('page-1') ? 'wss://app-a.fixture.test/ws' : 'wss://app-b.fixture.test/ws'
        const ws = new FakeWebSocketRoute(wsUrl)
        await ctx.wsHandler(ws)
        wsResults.push({
          phase: url.includes('page-1') ? 'asgn-1' : 'asgn-2',
          connected: ws.connected,
          closedCode: ws.closedWith?.code,
        })
      }

      const browser = new ScopedBrowser(broker, { launchBrowser: async () => fake.asPlaywright() })
      t.after(() => browser.close())

      // Assignment 1 creates and checks out the pooled context with grant1.
      const [r1] = await browser.visitPages(
        [{ origin: originA, pathAndQuery: '/page-1', runId: 'run-h24', persona: 'admin', assignmentId: 'asgn-1' }],
        grant1,
        AbortSignal.timeout(10_000),
      )
      assert.equal(r1.status, 200)
      assert.equal(r1.exchanges.length, 1)
      assert.equal(browser.getPoolStats().contextsCreated, 1)

      // Revoke grant1 (simulating Assignment 1 finishing and its grant expiring/revoking).
      grant1Revoked = true
      const grant1ChecksAfterAsgn1 = grant1Checks.length

      // Assignment 2 on the SAME origin reuses the EXACT SAME pooled context (same runId + persona + origin) with grant2.
      const [r2] = await browser.visitPages(
        [{ origin: originA, pathAndQuery: '/page-2', runId: 'run-h24', persona: 'admin', assignmentId: 'asgn-2' }],
        grant2,
        AbortSignal.timeout(10_000),
      )
      assert.equal(browser.getPoolStats().contextsCreated, 1, 'same-origin pooled context must be reused across assignments')
      assert.equal(r2.status, 200, 'Assignment 2 must succeed using grant2 instead of failing on revoked grant1')
      assert.equal(r2.exchanges.length, 1)
      assert.deepEqual(seenGrants, [
        { path: '/page-1', grantId: 'grant-1' },
        { path: '/page-2', grantId: 'grant-2' },
      ])
      assert.equal(grant1Checks.length, grant1ChecksAfterAsgn1, 'revoked grant1 must not be consulted during Assignment 2')
      assert.ok(grant2Checks.includes(originA), 'live grant2 must be consulted during Assignment 2')
      assert.deepEqual(wsResults, [
        { phase: 'asgn-1', connected: true, closedCode: undefined },
        { phase: 'asgn-2', connected: true, closedCode: undefined },
      ], 'WebSocket guard must also read the live activeGrant on each assignment')

      // Assignment 3 on a DIFFERENT origin (originB) MUST isolate into a new pooled context (H9: no cross-origin cookie/storage bleed).
      const [r3] = await browser.visitPages(
        [{ origin: originB, pathAndQuery: '/page-3', runId: 'run-h24', persona: 'admin', assignmentId: 'asgn-3' }],
        grant2,
        AbortSignal.timeout(10_000),
      )
      assert.equal(r3.status, 200)
      assert.equal(browser.getPoolStats().contextsCreated, 2, 'cross-origin visit must allocate a distinct isolated pooled context')

      // After release (no active checkout), stray HTTP and WS requests must fail closed.
      const ctx = fake.contexts[0]!
      const abortedBefore = ctx.aborted.length
      await ctx.routeHandler!(new FakeRoute({ url: `${originA}/stray`, method: 'GET' }, ctx))
      assert.equal(ctx.aborted.length, abortedBefore + 1, 'stray HTTP request after release must be aborted fail-closed')
      const strayWs = new FakeWebSocketRoute('wss://app-a.fixture.test/stray')
      await ctx.wsHandler!(strayWs)
      assert.equal(strayWs.connected, false, 'stray WS upgrade after release must fail closed')
      assert.equal(strayWs.closedWith?.code, 1008)
    })
  })

  // ============================================================================
  // H-30: Run deletion mid-OOB-drain / mid-finalize without unhandled rejections
  // ============================================================================

  function waitMicrotasks(ms = 30): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
  }

  describe('H-30: run deletion mid-OOB-drain / finalize safety', () => {
    test('deleting a run mid-OOB-drain emits zero unhandled rejections and clears drain state', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const { storage } = makeStore(t, 'kovo-h30-delete-mid-drain-')
      const { runId } = await setupApprovedRun(storage, { seeds: ['https://h30.fixture.test'], tier: 3, environment: 'public' })
      storage.updateRun(runId, { phase: 'verification', status: 'running' })
      const run = storage.run(runId)

      let resolveDrain!: (res: OobDrainResult) => void
      const drainPromise = new Promise<OobDrainResult>(resolve => { resolveDrain = resolve })
      const errors: unknown[] = []

      const host: FinalizeHost = {
        storage,
        relay: {
          pending: () => [{ id: 'sub-1' }],
          promoteLate: () => [],
        },
        draining: new Set(),
        lastDrain: new Map(),
        drain: () => drainPromise,
        onError: err => errors.push(err),
      }

      scheduleFinalReport(host, run)
      assert.equal(host.draining.has(runId), true)
      assert.equal(isOobDrainActive(runId), true)

      // Delete the run while OOB drain is still in flight.
      const deleted = storage.deleteRun(runId)
      assert.equal(deleted.deleted, true)

      // Resolve the deferred drain AFTER the run row is gone.
      resolveDrain({ oobDrainMs: 25, promotedLate: 0, remaining: 1 })
      await waitMicrotasks(40)

      assert.equal(unhandled.length, 0, 'deleting a run mid-OOB-drain must never emit unhandledRejection')
      assert.equal(errors.length, 0, 'deleted-run race must not surface as an unexpected storage error')
      assert.equal(host.draining.has(runId), false, 'draining lock must be released')
      assert.equal(host.lastDrain.has(runId), false, 'lastDrain entry for deleted run must be cleared')
      assert.equal(isOobDrainActive(runId), false)
    })

    test('deleteRunWithActiveGuard refuses active drain without stopActive and cancels drain promptly with stopActive', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const { storage } = makeStore(t, 'kovo-h30-guard-drain-')
      const { runId } = await setupApprovedRun(storage, { seeds: ['https://h30-guard.fixture.test'], tier: 3, environment: 'public' })
      storage.updateRun(runId, { phase: 'verification', status: 'running' })
      const run = storage.run(runId)

      const relay: OobDrainRelay = {
        pending: () => [{ id: 'sub-long' }],
        promoteLate: () => [],
      }
      const host: FinalizeHost = {
        storage,
        relay,
        draining: new Set(),
        lastDrain: new Map(),
        drain: id => drainPendingOob(relay, id, { graceMs: 30_000, pollMs: 5_000 }),
      }
      scheduleFinalReport(host, run)
      assert.equal(isOobDrainActive(runId), true)

      const mockExec = { wake: () => {}, getLabTargetHandle: () => undefined }
      const mockLab = { getTarget: () => undefined, stopLabTarget: async () => undefined }

      // Without stopActive, active/draining run cannot be deleted.
      await assert.rejects(
        () => deleteRunWithActiveGuard(storage, mockExec, mockLab, { runId }),
        /currently active/i,
      )

      // With stopActive, delete cancels the 30s drain promptly and deletes the run with zero unhandled rejections.
      const started = Date.now()
      const res = await deleteRunWithActiveGuard(storage, mockExec, mockLab, {
        runId,
        stopActive: true,
        waitTimeoutMs: 2_000,
      })
      const elapsedMs = Date.now() - started
      await waitMicrotasks(40)

      assert.equal(res.deleted, true)
      assert.ok(elapsedMs < 1_500, `expected OOB drain cancellation to complete promptly, took ${elapsedMs} ms`)
      assert.equal(unhandled.length, 0, 'Stop & Delete during OOB drain must emit zero unhandled rejections')
      assert.equal(host.draining.has(runId), false)
      assert.equal(isOobDrainActive(runId), false)
    })

    test('FOREIGN KEY race mid-finalize is ignored while genuine unexpected storage bugs are NOT swallowed', async (t: TestContext) => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      process.on('unhandledRejection', onUnhandled)
      t.after(() => process.off('unhandledRejection', onUnhandled))

      const fakeRun = {
        id: 'run-fk-race',
        status: 'running',
        phase: 'verification',
        coordinatorId: 'coord-1',
      } as Run

      // 1. FOREIGN KEY constraint failure during async finalize -> benign deleted-run race.
      const fkErrors: unknown[] = []
      const fkStore: FinalizeStore = {
        run: () => fakeRun,
        transaction: fn => fn(),
        updateRun: () => ({ ...fakeRun, phase: 'complete', status: 'complete' }),
        writeReport: () => 'report',
        message: () => {
          const err = Object.assign(new Error('FOREIGN KEY constraint failed'), { code: 'SQLITE_CONSTRAINT_FOREIGNKEY' })
          throw err
        },
      }
      const fkHost: FinalizeHost = {
        storage: fkStore,
        relay: { pending: () => [{ id: 's1' }], promoteLate: () => [] },
        draining: new Set(),
        lastDrain: new Map(),
        drain: async () => ({ oobDrainMs: 1, promotedLate: 0, remaining: 0 }),
        onError: err => fkErrors.push(err),
      }
      scheduleFinalReport(fkHost, fakeRun)
      await waitMicrotasks(30)
      assert.equal(unhandled.length, 0)
      assert.equal(fkErrors.length, 0, 'FOREIGN KEY deleted-run race must be ignored cleanly')
      assert.equal(fkHost.draining.has(fakeRun.id), false)

      // 2. Genuine unexpected storage error (e.g. disk I/O error) must NOT be swallowed.
      const ioErr = Object.assign(new Error('SQLITE_IOERR: disk I/O error'), { code: 'SQLITE_IOERR' })
      assert.equal(isDeletedRunRaceError(ioErr), false)
      assert.equal(isDeletedRunRaceError(new Error('Run not found.')), true)
      assert.equal(isDeletedRunRaceError(Object.assign(new Error('FOREIGN KEY constraint failed'), { code: 'SQLITE_CONSTRAINT_FOREIGNKEY' })), true)

      const brokenStore: FinalizeStore = {
        run: () => fakeRun,
        transaction: fn => fn(),
        updateRun: () => { throw ioErr },
        writeReport: () => 'report',
        message: () => undefined,
      }
      const observedErrors: unknown[] = []
      const brokenHost: FinalizeHost = {
        storage: brokenStore,
        relay: { pending: () => [{ id: 's1' }], promoteLate: () => [] },
        draining: new Set(),
        lastDrain: new Map(),
        drain: async () => ({ oobDrainMs: 1, promotedLate: 0, remaining: 0 }),
        onError: err => observedErrors.push(err),
      }

      // Sync commitFinalReport rethrows genuine storage bugs.
      assert.throws(() => commitFinalReport(brokenHost, fakeRun), /SQLITE_IOERR/)

      // Async scheduleFinalReport surfaces genuine storage bugs to onError (not silently swallowed).
      scheduleFinalReport(brokenHost, fakeRun)
      await waitMicrotasks(30)
      assert.equal(observedErrors.length, 1, 'genuine unexpected storage error must be surfaced')
      assert.equal(observedErrors[0], ioErr)
      assert.equal(unhandled.length, 0)
    })
  })

  // ============================================================================
  // H-31: Warm-pool owner PID label + PID-safe removeStaleCreated / removeInactive
  // ============================================================================

  async function getGuaranteedDeadPid(): Promise<number> {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' })
    const pid = child.pid!
    await new Promise<void>(resolve => child.once('exit', () => resolve()))
    return pid
  }

  describe('H-31: warm-pool owner PID attribution and stale sweep isolation', () => {
    test('WarmWorkerPool and workerContainerCreateArgs stamp kovo.owner_pid and kovo.pool_instance', async () => {
      const dockerCalls: string[][] = []
      const runner: DockerRunner = async args => {
        dockerCalls.push([...args])
        return ''
      }

      const directArgs = workerContainerCreateArgs({
        image: 'kovo-worker:v4',
        name: `kovo-${randomUUID()}`,
        assignmentId: 'asgn-labels',
        runLabel: 'run-labels',
        poolInstanceId: 'pool-inst-1',
      })
      assert.ok(directArgs.includes(`${WORKER_OWNER_PID_LABEL}=${process.pid}`))
      assert.ok(directArgs.includes(`${WORKER_POOL_INSTANCE_LABEL}=pool-inst-1`))

      const pool = new WarmWorkerPool({
        cell: 'cell-h31',
        image: 'kovo-worker:v4',
        dockerRunner: runner,
        runLabel: 'run-h31',
        capacity: 1,
      })
      try {
        const warmed = await pool.warm()
        assert.ok(warmed)
        const createCall = dockerCalls.find(args => args[0] === 'container' && args[1] === 'create')!
        assert.ok(createCall, 'WarmWorkerPool.warm() must invoke docker container create')
        assert.ok(createCall.includes(`${WORKER_OWNER_PID_LABEL}=${process.pid}`), 'warm container must carry owner PID label')
        assert.ok(createCall.includes(`${WORKER_POOL_INSTANCE_LABEL}=${pool.instanceId}`), 'warm container must carry pool instance ID label')
      } finally {
        await pool.close()
      }
    })

    test('removeStaleCreated() skips containers with live PID, sweeps dead PID, and applies grace threshold to unlabelled containers', async () => {
      const deadPid = await getGuaranteedDeadPid()
      assert.equal(isOwnerPidAlive(process.pid), true, 'current process PID must be reported alive')
      assert.equal(isOwnerPidAlive(deadPid), false, 'exited child PID must be reported dead (ESRCH)')

      const now = Date.now()
      const liveOldId = '1'.repeat(64)
      const liveOldName = `kovo-${randomUUID()}`
      const deadOldId = '2'.repeat(64)
      const deadOldName = `kovo-${randomUUID()}`
      const deadFreshId = '3'.repeat(64)
      const deadFreshName = `kovo-${randomUUID()}`
      const unlabelledOldId = '4'.repeat(64)
      const unlabelledOldName = `kovo-${randomUUID()}`
      const unlabelledFreshId = '5'.repeat(64)
      const unlabelledFreshName = `kovo-${randomUUID()}`

      const lsRows = [
        // Aged idle warm container owned by a LIVE parallel process -> MUST BE SKIPPED!
        `${liveOldId}\t${liveOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t${process.pid}\tpool-live-peer`,
        // Aged container owned by a DEAD process -> MUST BE SWEPT!
        `${deadOldId}\t${deadOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t${deadPid}\tpool-dead-old`,
        // Recent container owned by a DEAD process -> MUST BE SWEPT!
        `${deadFreshId}\t${deadFreshName}\t${now - 2_000}\t2026-11-25 00:00:00 +0000 UTC\t${deadPid}\tpool-dead-fresh`,
        // Legacy unlabelled aged container -> MUST BE SWEPT!
        `${unlabelledOldId}\t${unlabelledOldName}\t${now - 10 * 60_000}\t2026-11-25 00:00:00 +0000 UTC\t\t`,
        // Legacy unlabelled fresh container (within grace window) -> MUST BE SKIPPED!
        `${unlabelledFreshId}\t${unlabelledFreshName}\t${now - 1_000}\t2026-11-25 00:00:00 +0000 UTC\t\t`,
      ].join('\n')

      const removedIds: string[] = []
      let sawOwnerPidFormat = false
      const runner: DockerRunner = async args => {
        if (args[0] === 'container' && args[1] === 'ls') {
          const formatArg = args[args.indexOf('--format') + 1] ?? ''
          if (formatArg.includes(WORKER_OWNER_PID_LABEL)) sawOwnerPidFormat = true
          return lsRows
        }
        if (args[0] === 'container' && args[1] === 'rm') {
          const forceIdx = args.indexOf('--force')
          removedIds.push(...args.slice(forceIdx + 1))
          return ''
        }
        return ''
      }

      const backend = new LinuxWorkerBackend({ dockerRunner: runner, staleCreatedMs: 120_000 })
      await backend.reclaimInactive()

      assert.equal(sawOwnerPidFormat, true, 'removeStaleCreated must query kovo.owner_pid label from Docker')
      assert.ok(!removedIds.includes(liveOldId), 'live-PID idle warm container must NEVER be swept even when older than grace window')
      assert.ok(removedIds.includes(deadOldId), 'aged dead-PID container must be swept')
      assert.ok(removedIds.includes(deadFreshId), 'dead-PID container must be swept even when recently created')
      assert.ok(removedIds.includes(unlabelledOldId), 'aged unlabelled container must be swept')
      assert.ok(!removedIds.includes(unlabelledFreshId), 'fresh unlabelled container within grace threshold must be spared')
    })

    test('removeInactive(owner) spares containers labeled with a live sibling PID while reaping dead-PID and unlabelled orphans', async (t: TestContext) => {
      const wsDir = mkdtempSync(join(tmpdir(), 'kovo-h31-ws-'))
      t.after(() => rmSync(wsDir, { recursive: true, force: true }))
      const deadPid = await getGuaranteedDeadPid()

      const liveSiblingId = 'a'.repeat(64)
      const liveSiblingName = `kovo-${randomUUID()}`
      const deadOrphanId = 'b'.repeat(64)
      const deadOrphanName = `kovo-${randomUUID()}`
      const legacyOrphanId = 'c'.repeat(64)
      const legacyOrphanName = `kovo-${randomUUID()}`
      const now = Date.now()

      const removedIds: string[] = []
      const runner: DockerRunner = async args => {
        if (args[0] === 'container' && args[1] === 'ls') {
          const hasWorkspaceFilter = args.some(a => a.startsWith('label=dev.kovo.workspace='))
          if (!hasWorkspaceFilter) return ''
          return [
            `${liveSiblingId}\t${liveSiblingName}\t${now - 60_000}\t2026-11-25 00:00:00 +0000 UTC\tother-session-1\t${process.pid}`,
            `${deadOrphanId}\t${deadOrphanName}\t${now - 60_000}\t2026-11-25 00:00:00 +0000 UTC\tother-session-2\t${deadPid}`,
            `${legacyOrphanId}\t${legacyOrphanName}\t${now - 60_000}\t2026-11-25 00:00:00 +0000 UTC\tother-session-3\t`,
          ].join('\n')
        }
        if (args[0] === 'container' && args[1] === 'rm') {
          const forceIdx = args.indexOf('--force')
          removedIds.push(...args.slice(forceIdx + 1))
          return ''
        }
        return ''
      }

      const backend = new LinuxWorkerBackend({
        workspace: { id: 'ws-h31', directory: wsDir },
        dockerRunner: runner,
      })
      t.after(() => backend.closeWarmPool())
      await backend.reclaimInactive()

      assert.ok(!removedIds.includes(liveSiblingId), 'live sibling PID container in same workspace must be spared')
      assert.ok(removedIds.includes(deadOrphanId), 'dead-PID container in same workspace must be reaped')
      assert.ok(removedIds.includes(legacyOrphanId), 'unlabelled orphan in same workspace must be reaped')
    })
  })
})

// Consolidated from tests/t1-sse-cancel.test.ts.
describe('SSE stream cancellation', () => {
  function setupTempRun() {
    const prevDataDir = process.env.KOVO_DATA_DIR
    const dir = mkdtempSync(join(tmpdir(), 'kovo-sse-cancel-'))
    process.env.KOVO_DATA_DIR = dir
    const db = store()
    const project = db.createProject({
      requestId: randomUUID(),
      name: 'SSE Cancel Test',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = db.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify SSE stream cancellation safety',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    const cleanup = () => {
      if (prevDataDir === undefined) delete process.env.KOVO_DATA_DIR
      else process.env.KOVO_DATA_DIR = prevDataDir
      rmSync(dir, { recursive: true, force: true })
    }
    return { db, run, cleanup }
  }

  test('SSE stream cancel before request.signal abort does not throw or leak unhandled rejections', async (t) => {
    const { db, run, cleanup } = setupTempRun()
    const unhandled: unknown[] = []
    const onUnhandled = (err: unknown) => unhandled.push(err)
    process.on('unhandledRejection', onUnhandled)
    t.after(() => {
      process.off('unhandledRejection', onUnhandled)
      cleanup()
    })

    const ac = new AbortController()
    const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
    const res = eventsResponse(req, run.id)
    assert.equal(res.status, 200)
    assert.ok(res.body)

    const reader = res.body.getReader()
    const first = await reader.read()
    assert.equal(first.done, false)
    assert.match(new TextDecoder().decode(first.value), /^retry: 700/)

    // Cancel the ReadableStream before request.signal fires abort (simulates navigating away).
    await reader.cancel()

    // Subsequent DB events and late abort signal must be harmless no-ops.
    db.event(run.id, 'run.note', 'after cancel')
    ac.abort()
    await new Promise((r) => setTimeout(r, 20))

    assert.deepEqual(unhandled, [])
  })

  test('SSE stream cancel mid-flush (both write and catch paths) never throws or calls controller.error', async (t) => {
    const { db, run, cleanup } = setupTempRun()
    const unhandled: unknown[] = []
    const onUnhandled = (err: unknown) => unhandled.push(err)
    process.on('unhandledRejection', onUnhandled)
    t.after(() => {
      process.off('unhandledRejection', onUnhandled)
      cleanup()
    })

    // Case 1: cancel() happens during db.eventsAfter() before write() -> controller.enqueue()
    {
      const ac = new AbortController()
      const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
      const res = eventsResponse(req, run.id)
      assert.ok(res.body)
      const reader = res.body.getReader()
      await reader.read()

      const origEventsAfter = db.eventsAfter.bind(db)
      let triggered = false
      let cancelPromise: Promise<void> | undefined
      db.eventsAfter = ((...args: Parameters<typeof db.eventsAfter>) => {
        if (!triggered) {
          triggered = true
          cancelPromise = reader.cancel()
          return [{
            id: 999,
            runId: run.id,
            kind: 'run.note',
            payload: { message: 'mid-flush' },
            createdAt: Date.now(),
          }]
        }
        return origEventsAfter(...args)
      }) as typeof db.eventsAfter

      try {
        db.event(run.id, 'run.note', 'trigger-1')
        await cancelPromise
      } finally {
        db.eventsAfter = origEventsAfter
      }
      ac.abort()
    }

    // Case 2: cancel() happens during db.eventsAfter() and db.eventsAfter() throws -> flush() catch block
    {
      const ac = new AbortController()
      const req = new Request(`http://localhost/api/runs/${run.id}/events?since=0`, { signal: ac.signal })
      const res = eventsResponse(req, run.id)
      assert.ok(res.body)
      const reader = res.body.getReader()
      await reader.read()

      const origEventsAfter = db.eventsAfter.bind(db)
      let triggered = false
      let cancelPromise: Promise<void> | undefined
      db.eventsAfter = ((...args: Parameters<typeof db.eventsAfter>) => {
        if (!triggered) {
          triggered = true
          cancelPromise = reader.cancel()
          throw new Error('simulated db error mid-flush after cancel')
        }
        return origEventsAfter(...args)
      }) as typeof db.eventsAfter

      try {
        db.event(run.id, 'run.note', 'trigger-2')
        await cancelPromise
      } finally {
        db.eventsAfter = origEventsAfter
      }
      ac.abort()
    }

    await new Promise((r) => setTimeout(r, 20))
    assert.deepEqual(unhandled, [])
  })
})
