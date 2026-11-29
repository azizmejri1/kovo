/**
 * W1-C (Wave 1 Stream C) — runtime/llm + runtime/sandbox + retry-governor split + worker ANALYZERS.
 *
 * Fast, hermetic (<2s, no network, no Docker, no real child processes):
 *   1. `FAILURE_POLICY` + `ModelPool` fault-injection attempt sequences (sticky affinity, anti-bounce,
 *      warm short-`Retry-After` retry vs. failover, hard-failure immediate failover).
 *   2. `SandboxRuntime` SPI contract for the `docker` and `process` runtimes.
 *   3. Worker `ANALYZERS` / `SAST_ENGINES` declarative dispatch tables.
 *   4. `retry-governor.ts` kernel remediation parity + purity boundary vs. the extracted
 *      `runtime/llm/retry-backoff.ts`.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import {
  FAILURE_POLICY,
  clampRateLimitCooldownMs,
  decideProfileCooldown,
  failureKindPolicy,
  isTransientFailureStatus,
  poolFailureCooldownUntilMs,
  resolveStatusFailureRule,
} from '../src/server/runtime/llm/failure-policy.ts'
import { ModelPool, orderProfiles, type ModelPoolFailure } from '../src/server/runtime/llm/model-pool.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { ProviderFailureError, classifyProviderFailure, orderProfiles as providerOrderProfiles } from '../src/server/runtime/llm/provider.ts'
import {
  RetryGovernor,
  computeProviderRetryBackoffMs,
  consumeLatestProviderFailureForProfile,
  defaultRetryGovernor,
  isProviderFailureCode,
  noteLatestProviderFailureForProfile,
  peekLatestProviderFailureForProfile,
  type RetryEvaluationInput,
} from '../src/server/runtime/llm/retry-backoff.ts'
import {
  deriveBooleanRemediationCode,
  deriveImpactRemediationCode,
  isCompositeRejectedOracleCode,
  isPositiveRemediationOracleCode,
  isTypedOracleRemediationCode,
  isUnbuildableReceiptOracleCode,
} from '../src/server/retry-governor.ts'
import * as kernelRetryGovernor from '../src/server/retry-governor.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { SANDBOX_RUNTIMES } from '../src/server/runtime/sandbox/runtimes/index.ts'
import { createSandboxRuntimeRegistry, type ProcessSandboxDeps } from '../src/server/runtime/sandbox/spi.ts'
import { dockerSandboxRuntime } from '../src/server/runtime/sandbox/runtimes/docker.ts'
import { processSandboxRuntime } from '../src/server/runtime/sandbox/runtimes/process.ts'
import { LinuxWorkerBackend, sastEngineSchema, type WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  ANALYZERS,
  ANALYZER_NAMES,
  diffResponse,
  isAnalyzerName,
  jwtInspect,
  runAnalyzer,
  secretScan,
  techFingerprint,
  type AnalyzerName,
} from '../worker/analyzers.ts'
import { SAST_ENGINES, SAST_ENGINE_IDS } from '../worker/bridge.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// ============================================================================
// 1. FAILURE_POLICY + ModelPool fault injection
// ============================================================================

function profile(id: string, priority: number, overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id,
    name: `W1C ${id}`,
    endpoint: 'https://models.invalid/v1',
    model: 'w1c-model',
    protocol: 'responses',
    key: `w1c-key-${id}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 1,
    cachedInputCostPerMtok: 0.25,
    outputCostPerMtok: 4,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  }
}

function fakeClock(start = 1_000_000) {
  const clock = { t: start, now: () => clock.t, advance: (ms: number) => { clock.t += ms } }
  return clock
}

const rateLimited = (retryAfterMs?: number): ModelPoolFailure => ({ kind: 'rate_limited', hard: false, retryable: true, ...(retryAfterMs !== undefined ? { retryAfterMs } : {}) })
const authFailure: ModelPoolFailure = { kind: 'auth', hard: true, retryable: false }
const quotaFailure: ModelPoolFailure = { kind: 'quota', hard: true, retryable: false }
const serverFailure: ModelPoolFailure = { kind: 'server', hard: false, retryable: true }

type Outcome = 'ok' | ModelPoolFailure

/**
 * Minimal deterministic driver mirroring `providerPool`'s per-turn loop over `ModelPool`
 * decisions: returns the attempted candidate ids (and planned waits) for one logical call.
 */
function driveTurn(pool: ModelPool, script: (candidateId: string, attempt: number) => Outcome, maxTransportRetries = 1, baseMs = 350): { attempts: string[]; waits: number[]; winner: string | null } {
  const ordered = pool.candidates(1_000)
  const attempts: string[] = []
  const waits: number[] = []
  let transientAttempts = 0
  for (let idx = 0; idx < ordered.length; idx++) {
    const candidate = ordered[idx]
    for (let attempt = 0; ; ) {
      attempts.push(candidate.id)
      const outcome = script(candidate.id, attempt)
      if (outcome === 'ok') {
        pool.noteSuccess(candidate.id)
        return { attempts, waits, winner: candidate.id }
      }
      if (!pool.canFailover(outcome)) return { attempts, waits, winner: null }
      pool.noteFailure(candidate.id, outcome)
      const wait = pool.planRetry(outcome, { candidateId: candidate.id, isLastCandidate: idx === ordered.length - 1, attempt, transientAttempts, maxTransportRetries, baseMs })
      if (wait === null) break
      waits.push(wait)
      transientAttempts++
      attempt++
    }
  }
  return { attempts, waits, winner: null }
}

test('W1-C FAILURE_POLICY: one frozen table drives status classification, kind defaults, cooldowns and transport caps', () => {
  assert.ok(Object.isFrozen(FAILURE_POLICY))
  assert.ok(Object.isFrozen(FAILURE_POLICY.kinds))
  assert.ok(Object.isFrozen(FAILURE_POLICY.statuses))
  assert.deepEqual(Object.keys(FAILURE_POLICY.kinds).sort(), ['auth', 'context_overflow', 'quota', 'rate_limited', 'server', 'stall', 'stream_drop'])
  for (const kind of Object.keys(FAILURE_POLICY.kinds)) assert.equal(isProviderFailureCode(kind), true, kind)

  // Status table ↔ classifier parity (the classifier is a thin lookup over the table).
  for (const status of [401, 402, 403, 404, 429, 500, 502, 503, 599]) {
    const rule = resolveStatusFailureRule(status)
    assert.ok(rule, `rule for ${status}`)
    const typed = classifyProviderFailure('', { status, retryAfterMs: 1_500 })
    assert.ok(typed instanceof ProviderFailureError, `typed failure for ${status}`)
    assert.equal(typed.kind, rule.kind)
    assert.equal(typed.retryable, rule.retryable)
    assert.equal(typed.hard, rule.hard)
    assert.equal(typed.status, status)
    assert.equal(typed.retryAfterMs, rule.carriesRetryAfter ? 1_500 : undefined)
    assert.equal(typed.message, rule.message ?? `The model provider returned HTTP ${status}.`)
    assert.equal(isTransientFailureStatus(status), rule.retryable && !rule.hard)
  }
  for (const status of [200, 400, 418, 600]) assert.equal(resolveStatusFailureRule(status), null, String(status))
  assert.equal(isTransientFailureStatus(429), true)
  assert.equal(isTransientFailureStatus(503), true)
  assert.equal(isTransientFailureStatus(404), false)

  // Kind defaults feed ProviderFailureError when the producer does not override them.
  for (const kind of ['rate_limited', 'quota', 'auth', 'server', 'stall', 'stream_drop', 'context_overflow'] as const) {
    const err = new ProviderFailureError('x', { kind })
    assert.equal(err.retryable, failureKindPolicy(kind).retryable, kind)
    assert.equal(err.hard, failureKindPolicy(kind).hard, kind)
  }
  assert.equal(failureKindPolicy('context_overflow').failover, false)

  // Rate-limit cooldown clamp (shared by provider-stream burst handoff, ModelPool and the persisted circuit).
  assert.equal(clampRateLimitCooldownMs(undefined), 15_000)
  assert.equal(clampRateLimitCooldownMs(null), 15_000)
  assert.equal(clampRateLimitCooldownMs(10), 1_000)
  assert.equal(clampRateLimitCooldownMs(9_999_999), 300_000)
  assert.equal(clampRateLimitCooldownMs(4_321.9), 4_321)

  // Persisted circuit schedule.
  const now = 5_000_000
  const base = { now, kind: null, burstExhausted: false, retryAfterMs: null, cooldownUntilMs: null } as const
  assert.deepEqual(decideProfileCooldown({ ...base, hard: true, kind: 'auth', streak: 0 }), { healthState: 'open', cooldownUntil: now + 600_000, countsTowardStreak: false })
  assert.deepEqual(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 1 }), { healthState: 'half_open', cooldownUntil: now + 15_000, countsTowardStreak: true })
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 2 }).cooldownUntil, now + 30_000)
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 3 }).cooldownUntil, now + 60_000)
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'server', streak: 9 }).cooldownUntil, now + 300_000)
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'rate_limited', streak: 1, retryAfterMs: 7_000 }).cooldownUntil, now + 7_000)
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'rate_limited', streak: 1, cooldownUntilMs: now + 9_000_000 }).cooldownUntil, now + 300_000)
  assert.equal(decideProfileCooldown({ ...base, hard: false, kind: 'stall', burstExhausted: true, streak: 4 }).healthState, 'open')

  // Transport caps are the retry-backoff defaults.
  assert.equal(computeProviderRetryBackoffMs({ retryAfterMs: 60_000, attempt: 1, baseMs: 350 }), FAILURE_POLICY.transport.maxRetryAfterSleepMs)
  assert.equal(computeProviderRetryBackoffMs({ attempt: 9, baseMs: 350 }), FAILURE_POLICY.transport.maxBackoffMs)
  assert.equal(FAILURE_POLICY.transport.maxWarmRetryAfterMs, 8_000)
  assert.equal(poolFailureCooldownUntilMs(serverFailure, now), null)
})

test('W1-C ModelPool: sticky session affinity keeps the pinned healthy candidate first across turns', () => {
  const clock = fakeClock()
  const pool = new ModelPool([profile('eq-a', 100), profile('eq-b', 100), profile('low', 10)], { now: clock.now, tick: 0 })
  const first = driveTurn(pool, () => 'ok')
  assert.ok(first.winner)
  for (let turn = 0; turn < 5; turn++) {
    clock.advance(60_000)
    const next = driveTurn(pool, () => 'ok')
    assert.deepEqual(next.attempts, [first.winner], `turn ${turn} stays on the warm candidate`)
  }
  assert.equal(pool.affinity.pinnedId, first.winner)
  // Exported ordering helper stays re-exported from provider.ts (same implementation).
  assert.equal(providerOrderProfiles, orderProfiles)
})

test('W1-C ModelPool: failover anti-bounce never thrashes back to a cooling or recovered primary', () => {
  const clock = fakeClock()
  const pool = new ModelPool([profile('primary', 100), profile('secondary', 50)], { now: clock.now, tick: 0 })
  assert.equal(pool.primary().id, 'primary')
  // Turn 1: primary 429s with a long Retry-After (no warm retry: it was never pinned) → fail over.
  const t1 = driveTurn(pool, id => (id === 'primary' ? rateLimited(20_000) : 'ok'))
  assert.deepEqual(t1.attempts, ['primary', 'secondary'])
  assert.equal(t1.winner, 'secondary')
  // Turn 2: primary is cooling down pool-locally → not attempted at all.
  assert.deepEqual(pool.candidates(1_000).map(p => p.id), ['secondary'])
  // Turn 3: cooldown elapsed and primary recovered, but the warm secondary stays first (no bounce).
  clock.advance(25_000)
  assert.deepEqual(pool.candidates(1_000).map(p => p.id), ['secondary', 'primary'])
  assert.deepEqual(driveTurn(pool, () => 'ok').attempts, ['secondary'])
})

test('W1-C ModelPool: warm short Retry-After (<= 8s) retries the pinned provider; longer Retry-After fails over', () => {
  const setup = () => {
    const clock = fakeClock()
    const pool = new ModelPool([profile('warm', 100), profile('cold', 50)], { now: clock.now, tick: 0 })
    driveTurn(pool, () => 'ok') // pins `warm`
    assert.equal(pool.affinity.pinnedId, 'warm')
    return pool
  }
  for (const retryAfterMs of [0, 2_500, 8_000]) {
    const pool = setup()
    const t = driveTurn(pool, (id, attempt) => (id === 'warm' && attempt === 0 ? rateLimited(retryAfterMs) : 'ok'))
    assert.deepEqual(t.attempts, ['warm', 'warm'], `retryAfter=${retryAfterMs} stays warm`)
    assert.deepEqual(t.waits, [retryAfterMs])
    assert.equal(t.winner, 'warm')
  }
  for (const retryAfterMs of [8_001, 30_000]) {
    const pool = setup()
    const t = driveTurn(pool, id => (id === 'warm' ? rateLimited(retryAfterMs) : 'ok'))
    assert.deepEqual(t.attempts, ['warm', 'cold'], `retryAfter=${retryAfterMs} fails over`)
    assert.deepEqual(t.waits, [])
    assert.equal(t.winner, 'cold')
  }
  // Only ONE warm retry per candidate: a second 429 on the warm provider fails over.
  const pool = setup()
  const twice = driveTurn(pool, id => (id === 'warm' ? rateLimited(1_000) : 'ok'))
  assert.deepEqual(twice.attempts, ['warm', 'warm', 'cold'])
  // A non-pinned, non-last candidate never gets the warm retry.
  const fresh = new ModelPool([profile('x', 100), profile('y', 50)], { now: fakeClock().now, tick: 0 })
  assert.equal(fresh.planRetry(rateLimited(1_000), { candidateId: 'x', isLastCandidate: false, attempt: 0, transientAttempts: 0, maxTransportRetries: 1, baseMs: 350 }), null)
})

test('W1-C ModelPool: hard failures (auth/quota) fail over immediately with a long circuit and no transport retry', () => {
  for (const hard of [authFailure, quotaFailure]) {
    const clock = fakeClock()
    const pool = new ModelPool([profile('a', 100), profile('b', 50)], { now: clock.now, tick: 0 })
    driveTurn(pool, () => 'ok') // pin `a` so even the warm path is offered the chance to retry
    const t = driveTurn(pool, id => (id === 'a' ? hard : 'ok'))
    assert.deepEqual(t.attempts, ['a', 'b'], `${hard.kind}: immediate failover`)
    assert.deepEqual(t.waits, [])
    // Even as the last candidate a hard failure is never transport-retried.
    assert.equal(pool.planRetry(hard, { candidateId: 'b', isLastCandidate: true, attempt: 0, transientAttempts: 0, maxTransportRetries: 5, baseMs: 350 }), null)
    // Circuit opening: the handed-off cooldown is the long hard circuit.
    const noted = pool.noteFailure('a', hard)
    assert.equal(noted.recordedAt, clock.t)
    assert.equal(noted.cooldownUntilMs, clock.t + FAILURE_POLICY.cooldown.hardMs)
  }
  // Transient server errors only retry on the last candidate, bounded by maxTransportRetries.
  const pool = new ModelPool([profile('only', 100)], { now: fakeClock().now, tick: 0 })
  const t = driveTurn(pool, () => serverFailure, 2, 100)
  assert.deepEqual(t.attempts, ['only', 'only', 'only'])
  assert.deepEqual(t.waits, [100, 200])
  // Context overflow never fails over (another candidate would repeat the same prompt).
  const overflow = new ModelPool([profile('p', 100), profile('q', 50)], { now: fakeClock().now, tick: 0 })
  assert.deepEqual(driveTurn(overflow, () => ({ kind: 'context_overflow', hard: false, retryable: false })).attempts, ['p'])
})

// ============================================================================
// 2. SandboxRuntime SPI
// ============================================================================

function fakeWorkerBackend(log: string[], extra: Record<string, unknown> = {}): WorkerBackend {
  return {
    run: async () => { log.push('run'); return { exitCode: 0, stdout: '', stderr: '', outputs: {} } as never },
    openSession: async (id: string) => { log.push(`session:${id}`); return {} as never },
    verifyStaticAst: async (id: string) => { log.push(`ast:${id}`); return {} as never },
    closeWarmPool: async () => { log.push('closeWarmPool') },
    ...extra,
  } as WorkerBackend
}

test('W1-C SandboxRuntime: registry exposes exactly the docker and process runtimes and fails closed', () => {
  assert.deepEqual([...SANDBOX_RUNTIMES.kinds], ['docker', 'process'])
  assert.equal(SANDBOX_RUNTIMES.get('docker'), dockerSandboxRuntime)
  assert.equal(SANDBOX_RUNTIMES.get('process'), processSandboxRuntime)
  const described = SANDBOX_RUNTIMES.describe()
  assert.deepEqual(described.map(d => [d.kind, d.isolation]), [['docker', 'container'], ['process', 'os_process']])
  assert.ok(described.every(d => d.capabilities.length > 0 && d.description.length > 0))
  assert.ok(dockerSandboxRuntime.capabilities.includes('session'))
  assert.deepEqual([...processSandboxRuntime.capabilities], ['untrusted_compute'])
  assert.throws(() => SANDBOX_RUNTIMES.get('wasm' as never), /unknown sandbox runtime kind/)
  assert.throws(() => SANDBOX_RUNTIMES.get('constructor' as never), /unknown sandbox runtime kind/)
  assert.throws(() => createSandboxRuntimeRegistry({ docker: processSandboxRuntime as never, process: processSandboxRuntime }), /declares kind 'process'/)
  assert.throws(() => createSandboxRuntimeRegistry({ docker: { ...dockerSandboxRuntime, capabilities: [] }, process: processSandboxRuntime }), /no capabilities/)
})

test('W1-C SandboxRuntime: docker runtime adapts LinuxWorkerBackend (session-capable) and treats other backends as replay-only', async () => {
  const backend = new LinuxWorkerBackend({ dockerRunner: async () => '', maxConcurrentVerifyContainers: 1 })
  assert.equal(backend.sandboxKind, 'docker')
  const live = backend.sandboxRuntime()
  assert.equal(live.kind, 'docker')
  assert.equal(live.isolation, 'container')
  assert.equal(live.backend, backend)
  assert.deepEqual([...live.capabilities].sort(), ['exec', 'session', 'static_ast', 'warm_pool'])
  assert.deepEqual(live.probe(), { available: true, reason: null })
  await live.dispose()
  await live.dispose()
  assert.equal(live.probe().available, false)

  const log: string[] = []
  const replay = SANDBOX_RUNTIMES.get('docker').create({ backend: fakeWorkerBackend(log) })
  assert.deepEqual([...replay.capabilities], ['static_ast'])
  const probe = replay.probe()
  assert.equal(probe.available, false)
  assert.ok(probe.reason?.includes('--verifier docker'), probe.reason ?? '')
  // Lifecycle delegation is a pure pass-through to the WorkerBackend contract.
  const signal = new AbortController().signal
  await replay.openSession('as-1', signal)
  await replay.exec({ command: 'true', files: [], outputs: [] } as never, signal)
  await replay.verifyStaticAst('as-2', {} as never, signal)
  await replay.dispose()
  await replay.dispose()
  assert.deepEqual(log, ['session:as-1', 'run', 'ast:as-2', 'closeWarmPool'])
})

test('W1-C SandboxRuntime: process runtime runs untrusted tasks on a process-isolated pool only', async () => {
  const calls: string[] = []
  let closed = false
  const pool: NonNullable<ProcessSandboxDeps['pool']> = {
    isolation: 'process',
    run: async <T,>(kind: string, payload: unknown) => { calls.push(`${kind}:${JSON.stringify(payload)}`); return { ok: true } as T },
    stats: () => ({ closed }),
    close: async () => { closed = true; calls.push('close') },
  }
  const runtime = SANDBOX_RUNTIMES.get('process').create({ pool })
  assert.equal(runtime.kind, 'process')
  assert.equal(runtime.isolation, 'os_process')
  assert.deepEqual([...runtime.capabilities], ['untrusted_compute'])
  assert.deepEqual(runtime.probe(), { available: true, reason: null })
  assert.deepEqual(await runtime.runTask('parse_json', { text: '{}' }), { ok: true })
  await runtime.dispose()
  assert.equal(runtime.probe().available, false)
  assert.deepEqual(calls, ['parse_json:{"text":"{}"}', 'close'])
  assert.throws(() => processSandboxRuntime.create({ pool: { ...pool, isolation: 'thread' } }), /process-isolated pool/)
})

test('W1-C SandboxRuntime: _WorkerProtocolParity type-only check stays inside runtime/sandbox/worker-backend.ts', () => {
  const src = readFileSync(join(REPO_ROOT, 'src/server/runtime/sandbox/worker-backend.ts'), 'utf8')
  assert.ok(src.includes("import type * as WorkerProtocol from '../../../../worker/protocol.ts'"), 'type-only worker/protocol.ts import')
  assert.ok(src.includes('type _WorkerProtocolParity = WorkerProtocol.AssertProtocolParity<['), '_WorkerProtocolParity assertion')
  // W4-D retired the flat `src/server/worker-backend.ts` D3=A shim; the canonical module is the only copy.
  assert.equal(existsSync(join(REPO_ROOT, 'src/server/worker-backend.ts')), false, 'flat worker-backend.ts shim must be deleted after W4-D')
  // Worker SAST engine table mirrors the host schema exactly (host side may import both).
  assert.deepEqual([...SAST_ENGINE_IDS], [...sastEngineSchema.options])
})

// ============================================================================
// 3. Worker ANALYZERS / SAST_ENGINES dispatch tables
// ============================================================================

/** Literal mirror of `AnalyzerName` (worker/protocol.ts) — keep in sync by hand, never import src. */
const W1C_EXPECTED_ANALYZERS: readonly AnalyzerName[] = [
  'js-harvest', 'jwt-inspect', 'graphql-parse', 'openapi-parse', 'diff-response',
  'dns-takeover', 'secret-scan', 'tech-fingerprint', 'call-graph',
]
/** Literal mirror of `sastEngineSchema` in src/server/**\/worker-backend.ts (same order). */
const W1C_EXPECTED_SAST_ENGINES = ['opengrep', 'ast-grep', 'gitleaks', 'trufflehog', 'trivy-fs', 'bandit'] as const

function w1cSampleToken(): string {
  const seg = (o: Record<string, unknown>) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: 'demo-user', iat: 1 })}.`
}

const w1cNoEvidence = (name: string): string => { throw new Error('Staged evidence file not found: ' + name) }

test('W1-C: ANALYZERS table covers every AnalyzerName exactly once with well-formed specs', () => {
  assert.deepEqual([...ANALYZER_NAMES].sort(), [...W1C_EXPECTED_ANALYZERS].sort())
  assert.deepEqual(Object.keys(ANALYZERS).sort(), [...W1C_EXPECTED_ANALYZERS].sort())
  const ids = Object.values(ANALYZERS).map(spec => spec.id)
  assert.equal(new Set(ids).size, ids.length, 'analyzer ids are unique')
  assert.ok(Object.isFrozen(ANALYZERS))
  assert.ok(Object.isFrozen(ANALYZER_NAMES))
  for (const [key, spec] of Object.entries(ANALYZERS)) {
    assert.equal(spec.id, key, `${key}: id matches its table key`)
    assert.ok(Object.isFrozen(spec), `${key}: spec frozen`)
    assert.ok(spec.description.trim().length > 0, `${key}: has a description`)
    assert.ok(['text', 'json-payload', 'response-pair', 'file-list'].includes(spec.input), `${key}: known input kind`)
    assert.ok(Array.isArray(spec.args) && spec.args.length > 0, `${key}: declares the args it reads`)
    assert.equal(typeof spec.run, 'function')
  }
})

test('W1-C: isAnalyzerName accepts table ids only (never inherited Object.prototype keys)', () => {
  for (const name of W1C_EXPECTED_ANALYZERS) assert.equal(isAnalyzerName(name), true, name)
  for (const bad of ['', 'no-such-tool', 'constructor', '__proto__', 'toString', 'hasOwnProperty', 'JS-HARVEST', 42, null, undefined, {}]) {
    assert.equal(isAnalyzerName(bad), false, String(bad))
  }
})

test('W1-C: runAnalyzer routes through the table with identical results to the underlying analyzers', () => {
  const token = w1cSampleToken()
  const inline = runAnalyzer('jwt-inspect', { text: token }, w1cNoEvidence)
  assert.deepEqual(inline, jwtInspect(token))
  assert.equal(inline.valid, true)
  assert.equal(inline.hasSignature, false)

  const staged = new Map([['tok.txt', token]])
  const read = (name: string): string => {
    const hit = staged.get(name)
    if (hit === undefined) throw new Error('Staged evidence file not found: ' + name)
    return hit
  }
  assert.deepEqual(runAnalyzer('jwt-inspect', { file: 'tok.txt' }, read), jwtInspect(token))

  // sourceName defaults: args.sourceName -> file -> 'inline'.
  assert.deepEqual(runAnalyzer('secret-scan', { text: 'benign text' }, w1cNoEvidence), secretScan('benign text', 'inline'))
  assert.equal(runAnalyzer('secret-scan', { text: 'benign text', sourceName: 'n.txt' }, w1cNoEvidence).sourceName, 'n.txt')

  const control = { status: 200, body: 'hello world page', mediaType: 'text/html' }
  const variant = { status: 404, body: 'not found page', mediaType: 'text/html' }
  staged.set('ctl.json', JSON.stringify(control))
  staged.set('var.json', JSON.stringify(variant))
  assert.deepEqual(runAnalyzer('diff-response', { controlFile: 'ctl.json', probeFile: 'var.json' }, read), diffResponse(control, variant))
  assert.deepEqual(runAnalyzer('diff-response', { control }, w1cNoEvidence), diffResponse(control, {}))

  const fpArgs = { url: 'http://app.test', headers: { server: 'nginx/1.25.3' } }
  assert.deepEqual(runAnalyzer('tech-fingerprint', fpArgs, w1cNoEvidence), techFingerprint(fpArgs))
  staged.set('fp.json', JSON.stringify(fpArgs))
  assert.deepEqual(runAnalyzer('tech-fingerprint', { file: 'fp.json' }, read), techFingerprint(fpArgs))

  const cg = runAnalyzer('call-graph', {}, w1cNoEvidence)
  assert.deepEqual(Object.keys(cg).sort(), ['edges', 'filesScanned', 'nodes', 'taintPaths'])
})

test('W1-C: unknown tools return undefined without throwing, after the eager evidence read', () => {
  for (const tool of ['no-such-tool', 'constructor', '__proto__', 'toString']) {
    assert.equal(runAnalyzer(tool as AnalyzerName, { text: 'x' }, w1cNoEvidence), undefined, tool)
  }
  // `args.file` is read before lookup for every tool (known or unknown), so a missing file throws.
  assert.throws(() => runAnalyzer('no-such-tool' as AnalyzerName, { file: 'missing.txt' }, w1cNoEvidence), {
    message: 'Staged evidence file not found: missing.txt',
  })
  assert.throws(() => runAnalyzer('diff-response', { file: 'missing.txt' }, w1cNoEvidence), {
    message: 'Staged evidence file not found: missing.txt',
  })
})

test('W1-C: SAST_ENGINES table covers every sastEngineSchema engine in canonical order', () => {
  assert.deepEqual([...SAST_ENGINE_IDS], [...W1C_EXPECTED_SAST_ENGINES])
  assert.deepEqual(Object.keys(SAST_ENGINES), [...W1C_EXPECTED_SAST_ENGINES])
  const ids = Object.values(SAST_ENGINES).map(spec => spec.id)
  assert.equal(new Set(ids).size, ids.length, 'engine ids are unique')
  assert.ok(Object.isFrozen(SAST_ENGINES))
  assert.ok(Object.isFrozen(SAST_ENGINE_IDS))
  for (const [key, spec] of Object.entries(SAST_ENGINES)) {
    assert.equal(spec.id, key)
    assert.ok(Object.isFrozen(spec))
    assert.ok(spec.description.trim().length > 0)
    assert.equal(typeof spec.run, 'function')
  }
  // Budget policy: only opengrep gets the dedicated weighted slice.
  const dedicated = Object.values(SAST_ENGINES).filter(spec => spec.budget === 'dedicated').map(spec => spec.id)
  assert.deepEqual(dedicated, ['opengrep'])
})

// ============================================================================
// 4. retry-governor.ts kernel remediation parity + purity boundary
// ============================================================================

const KERNEL_RETRY_GOVERNOR = 'src/server/retry-governor.ts'
const RETRY_BACKOFF = 'src/server/runtime/llm/retry-backoff.ts'

function parseTs(rel: string): ts.SourceFile {
  return ts.createSourceFile(rel, readFileSync(join(REPO_ROOT, rel), 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}

function relativeImportTargets(rel: string): string[] {
  const out: string[] = []
  for (const stmt of parseTs(rel).statements) {
    if ((ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const spec = stmt.moduleSpecifier.text
      if (spec.startsWith('.')) out.push(posix.normalize(posix.join(posix.dirname(rel), spec)))
    }
  }
  return out
}

test('W1-C retry-governor: kernel oracle remediation helpers are intact and behave identically', () => {
  assert.deepEqual(Object.keys(kernelRetryGovernor).sort(), [
    'deriveBooleanRemediationCode',
    'deriveImpactRemediationCode',
    'isCompositeRejectedOracleCode',
    'isPositiveRemediationOracleCode',
    'isTypedOracleRemediationCode',
    'isUnbuildableReceiptOracleCode',
  ])
  assert.equal(isPositiveRemediationOracleCode('remediation_access_denied'), true)
  assert.equal(isPositiveRemediationOracleCode('oracle_disagreement'), false)
  assert.equal(isPositiveRemediationOracleCode(undefined), false)
  assert.equal(isTypedOracleRemediationCode('boolean_or_timing', 'boolean', 'remediation_boolean_no_delta'), true)
  assert.equal(isTypedOracleRemediationCode('boolean_or_timing', 'timing', 'remediation_boolean_no_delta'), false)
  assert.equal(isTypedOracleRemediationCode('disclosure', 'any', 'remediation_access_denied'), true)
  assert.equal(isTypedOracleRemediationCode('unknown_recipe', 'any', 'remediation_access_denied'), false)
  assert.equal(isCompositeRejectedOracleCode('composite_stage_rejected'), true)
  assert.equal(isUnbuildableReceiptOracleCode('receipt_unbuildable'), true)
  assert.equal(isUnbuildableReceiptOracleCode('composite_stage_rejected'), false)
  const stable = { baselineStable: true, controlStable: true, probeStable: true, trueMatchesBaseline: true }
  assert.equal(deriveBooleanRemediationCode({ ...stable, changedPaths: [] }), 'remediation_boolean_no_delta')
  assert.equal(deriveBooleanRemediationCode({ ...stable, changedPaths: [], echoedOnly: true }), 'oracle_disagreement')
  assert.equal(deriveBooleanRemediationCode(undefined), 'oracle_disagreement')
  const actor = { handle: 'alice', tenant: 't1' }
  assert.equal(deriveImpactRemediationCode('authorization', [
    { arm: 'control', method: 'GET', status: 200, route: '/api/doc/1', actor },
    { arm: 'probe', method: 'GET', status: 403, route: '/api/doc/1', actor },
  ]), 'remediation_access_denied')
  assert.equal(deriveImpactRemediationCode('authorization', [
    { arm: 'control', method: 'GET', status: 200, route: '/api/doc/1', actor },
    { arm: 'probe', method: 'GET', status: 404, route: '/api/doc/1', actor },
  ]), 'oracle_disagreement')
})

test('W1-C retry-governor: kernel file is pure and never reaches runtime/** (D5=B demotion boundary)', () => {
  const sf = parseTs(KERNEL_RETRY_GOVERNOR)
  const imports = sf.statements.filter(s => ts.isImportDeclaration(s) || (ts.isExportDeclaration(s) && s.moduleSpecifier))
  assert.deepEqual(imports.map(s => s.getText(sf)), [], 'kernel retry-governor.ts has zero imports/re-exports')
  const identifiers = new Set<string>()
  const visit = (node: ts.Node) => {
    if (ts.isIdentifier(node)) identifiers.add(node.text)
    if (ts.isPropertyAccessExpression(node)) identifiers.add(node.getText(sf))
    ts.forEachChild(node, visit)
  }
  visit(sf)
  for (const banned of ['Date.now', 'Math.random', 'registerRunDisposer', 'Map', 'RetryGovernor', 'defaultRetryGovernor', 'latestProfileFailureMeta', 'ProviderFailureCode']) {
    assert.equal(identifiers.has(banned), false, `kernel retry-governor.ts must not reference ${banned}`)
  }
  const manifest = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as { files: string[] }
  assert.ok(manifest.files.includes(KERNEL_RETRY_GOVERNOR), 'retry-governor.ts stays a confirmation-kernel file')
  assert.equal(manifest.files.some(f => f.startsWith('src/server/runtime/')), false, 'no runtime/** file is kernel')
  for (const kernelFile of manifest.files) {
    const targets = relativeImportTargets(kernelFile)
    assert.equal(targets.some(t => t === RETRY_BACKOFF || t.startsWith('src/server/runtime/llm/')), false, `${kernelFile} must not import runtime/llm`)
  }
  const purity = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-purity-baseline.json'), 'utf8')) as { files: Record<string, unknown> }
  assert.equal(KERNEL_RETRY_GOVERNOR in purity.files, false, 'retry-governor.ts purity debt fully retired')
})

test('W1-C retry-backoff: profile failure handoff TTL, RetryGovernor budgets, and run disposer behave identically', () => {
  const id = `w1c-profile-${process.pid}`
  const meta = { kind: 'rate_limited' as const, hard: false, status: 429, recordedAt: 1_000 }
  noteLatestProviderFailureForProfile('', meta)
  assert.equal(peekLatestProviderFailureForProfile(''), null)
  noteLatestProviderFailureForProfile(id, meta)
  assert.deepEqual(peekLatestProviderFailureForProfile(id, 1_000 + 30_000), meta, 'peek within the 30s TTL')
  assert.deepEqual(consumeLatestProviderFailureForProfile(id, 1_000 + 30_000), meta)
  assert.equal(peekLatestProviderFailureForProfile(id, 1_000), null, 'consume clears')
  noteLatestProviderFailureForProfile(id, meta)
  assert.equal(peekLatestProviderFailureForProfile(id, 1_000 + 30_001), null, 'expired past the TTL')
  assert.equal(peekLatestProviderFailureForProfile(id, 1_000), null, 'expired entries are evicted')

  const input = (over: Partial<RetryEvaluationInput> = {}): RetryEvaluationInput => ({
    runId: 'w1c-run', path: 'provider_transient', retryKey: 'k1', retryable: true, stepSkills: [],
    runStatus: 'running', runPhase: 'investigation', budgetExhausted: false, requestBudgetExhausted: false,
    runCreatedAt: 0, maxDurationMs: 10_000, nowMs: 5_000, existingStepCount: 1, effectiveStepCap: 10, ...over,
  })
  const gov = new RetryGovernor()
  assert.equal(gov.evaluate(input()).allowed, true)
  gov.recordRetry('w1c-run', 'k1', 'provider_transient')
  assert.equal(gov.evaluate(input()).reason, 'retry_cap_reached')
  assert.equal(gov.evaluate(input({ retryKey: 'k2', nowMs: 10_000 })).reason, 'wall_clock_exhausted')
  assert.equal(gov.evaluate(input({ retryKey: 'k2', emitted: true, toolCallsExecutedInTurn: 1 })).reason, 'midstream_tool_call_executed')
  assert.deepEqual(gov.getRunStats('w1c-run'), { totalRetries: 1, providerRetries: 1, stallRetries: 0, stepRequeues: 0, keysTracked: 1 })
  gov.clearRun('w1c-run')
  assert.equal(gov.getRunStats('w1c-run'), null)

  // The process-wide governor is still evicted by the run-disposer registry.
  defaultRetryGovernor.recordRetry('w1c-disposed-run', 'k', 'step_requeue')
  assert.ok(defaultRetryGovernor.getRunStats('w1c-disposed-run'))
  const drained = runAllRunDisposers('w1c-disposed-run')
  assert.ok(JSON.stringify(drained).includes('retry-governor') || defaultRetryGovernor.getRunStats('w1c-disposed-run') === null)
  assert.equal(defaultRetryGovernor.getRunStats('w1c-disposed-run'), null)
})
