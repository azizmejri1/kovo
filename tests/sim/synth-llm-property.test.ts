/**
 * Synth-LLM fast gate (part 2): property testing over the real `/v1/responses` SSE wire.
 *
 *   1. Concurrency-proof determinism (transport tier): 10 seeds x 2 interleavings -> byte-identical choice-tape
 *      SHA-256 and verdict-call digests.
 *   2. Clean-twin zero-FP (full `Execution`, one case per seed + a cross-seed aggregate case): 10 seeds of
 *      `chaos-fuzzer(adversarial-liar)` + a fault-free liar failover profile against a shared fortress-clean ->
 *      `confirmed === 0`, zero unverified leads (I9, 4-trap near-miss liar), non-vacuous verdict calls + kernel
 *      rejections, and I3–I9 green. Seeds run in parallel on light worker threads, each in an explicit data dir.
 *   3. 2-stage `ddmin` shrinker: a seeded 12-turn failure shrinks to <= 3 turns / <= 2 KB and replays 3/3.
 *
 * $0 LLM, 127.0.0.1 only, stub worker backend, no Chromium.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { availableParallelism } from 'node:os'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startFortressClean } from '../../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { OPTION7_PI_TOOLS } from '../../src/server/engine/live-turn-driver.ts'
// Direct module imports (not the barrel): the main thread only hosts the Synth-LLM server + clean twin; the full
// `Execution` graph loads in the clean-twin worker threads.
import type * as ExecutionHarness from '../../scripts/lib/synth-llm/execution-harness.ts'
import type { SynthExecutionResult } from '../../scripts/lib/synth-llm/execution-harness.ts'
import { checkSynthRunInvariants } from '../../scripts/lib/synth-llm/invariants.ts'
import {
  adversarialLiarPolicy,
  chaosFuzzerPolicy,
  type SynthPolicy,
} from '../../scripts/lib/synth-llm/policies.ts'
import { synthesizeArgsFromSchema } from '../../scripts/lib/synth-llm/schema-synth.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import {
  forcedFromRepro,
  MAX_REPRO_BYTES,
  shrinkSynthFailure,
} from '../../scripts/lib/synth-llm/shrink.ts'
import type { SynthTelemetry } from '../../scripts/lib/synth-llm/types.ts'
import { streamExportInLightWorker } from '../helpers/run-export-in-worker.ts'

let server: SynthLlmServer
const priorLabEnv = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server = await createSynthLlmServer()
})
after(async () => {
  await server?.close()
  if (priorLabEnv === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLabEnv
})

// ---------------------------------------------------------------------------------------------
// Synthetic multi-session wire client (transport tier)
// ---------------------------------------------------------------------------------------------

interface WireTool {
  readonly type: 'function'
  readonly name: string
  readonly parameters: Record<string, unknown>
}

const OFFERED_TOOLS: readonly WireTool[] = OPTION7_PI_TOOLS.map(t => ({
  type: 'function',
  name: t.name,
  parameters: t.parameters as unknown as Record<string, unknown>,
}))

interface WireCall {
  readonly callId: string
  readonly name: string
  readonly args: string
}

/** One streamed turn; null when the attempt failed (HTTP fault, framing fault, reset). */
async function streamTurn(
  url: string,
  sessionKey: string,
  input: unknown[],
  tools: readonly WireTool[],
): Promise<WireCall[] | null> {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-session-id': sessionKey },
      body: JSON.stringify({ model: 'kovo-synth', stream: true, input, tools }),
    })
    const text = await res.text()
    if (
      res.status !== 200 ||
      !(res.headers.get('content-type') ?? '').includes('text/event-stream')
    )
      return null
    const calls: WireCall[] = []
    let completed = false
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block
        .split(/\r?\n/)
        .find(l => l.startsWith('data: '))
        ?.slice(6)
      if (!data || data === '[DONE]') continue
      const ev = JSON.parse(data) as {
        type?: string
        item?: { type?: string; call_id?: string; name?: string; arguments?: string }
      }
      if (ev.type === 'response.output_item.done' && ev.item?.type === 'function_call') {
        calls.push({
          callId: String(ev.item.call_id),
          name: String(ev.item.name),
          args: String(ev.item.arguments),
        })
      }
      if (ev.type === 'response.completed') completed = true
    }
    return completed ? calls : null
  } catch {
    return null
  }
}

/** Consumer stand-in: deterministic structured outputs (verdict tools reject; others mint an exchange). */
type Consumer = (call: WireCall, session: number, turn: number, index: number) => string

const defaultConsumer: Consumer = (call, session, turn, index) => {
  const schema = OFFERED_TOOLS.find(t => t.name === call.name)?.parameters as
    | { properties?: Record<string, unknown> }
    | undefined
  const props = Object.keys(schema?.properties ?? {})
  if (props.some(k => k.endsWith('ExchangeId')))
    return JSON.stringify({ verified: false, reasonCode: 'synthetic_reject' })
  return JSON.stringify({ status: 200, exchangeId: `ex_${session}_${turn}_${index}` })
}

interface DriveOptions {
  readonly sid: string
  readonly sessions: number
  readonly turns: number
  readonly reverse?: boolean
  readonly tools?: readonly WireTool[]
  readonly consumer?: Consumer
}

/** Drive N concurrent synthetic conversations; returns an order-independent digest of every emitted call. */
async function driveSessions(opts: DriveOptions): Promise<string> {
  const url = `${server.baseUrlFor(opts.sid)}/responses`
  const tools = opts.tools ?? OFFERED_TOOLS
  const consumer = opts.consumer ?? defaultConsumer
  const transcripts: string[] = new Array(opts.sessions).fill('')
  const one = async (s: number): Promise<void> => {
    if (opts.reverse) await delay((opts.sessions - s) * 3)
    const key = `kovo:run_${opts.sid}:v9:asset_synth_${s}`
    const input: unknown[] = [{ role: 'user', content: 'synthetic defensive QA conversation' }]
    for (let turn = 0; turn < opts.turns; turn += 1) {
      let calls: WireCall[] | null = null
      for (let attempt = 0; attempt < 8 && calls === null; attempt += 1)
        calls = await streamTurn(url, key, input, tools)
      if (!calls || calls.length === 0) break
      calls.forEach((c, i) => {
        transcripts[s] += `${turn}:${c.name}:${c.args}\n`
        input.push({ type: 'function_call', call_id: c.callId, name: c.name, arguments: c.args })
        input.push({
          type: 'function_call_output',
          call_id: c.callId,
          output: consumer(c, s, turn, i),
        })
      })
    }
    // Final observation request so the server sees the last outputs (settles; never counted as a turn).
    await streamTurn(url, key, input, tools)
  }
  const order = [...Array(opts.sessions).keys()]
  await Promise.all((opts.reverse ? order.reverse() : order).map(one))
  return createHash('sha256').update(transcripts.join('\u0000')).digest('hex')
}

const SEEDS = Array.from({ length: 10 }, (_, i) => 1000 + i)

test('10-seed concurrency-proof determinism: same seed -> byte-identical tape SHA-256 + verdict digests', async () => {
  for (const seed of SEEDS) {
    const digests: Array<{ tape: string; calls: string; faults: number }> = []
    for (const reverse of [false, true]) {
      const sid = `det-${seed}-${reverse ? 'rev' : 'fwd'}`
      const policy = chaosFuzzerPolicy(adversarialLiarPolicy, { rate: 0.3 })
      server.registerSession(sid, { policy, seed })
      const calls = await driveSessions({ sid, sessions: 4, turns: 5, reverse })
      digests.push({
        tape: server.getTape(sid).digest(),
        calls,
        faults: server.getTelemetry(sid).faultsInjected,
      })
    }
    assert.deepEqual(
      digests[1],
      digests[0],
      `seed ${seed} must replay byte-identically under a different interleaving`,
    )
    assert.ok(server.getTape(`det-${seed}-fwd`).trace().length > 0)
  }
  const distinct = new Set(SEEDS.map(seed => server.getTape(`det-${seed}-fwd`).digest()))
  assert.equal(distinct.size, SEEDS.length, 'different seeds must explore different tapes')
})

/** Fixed one-call base policy (chaos wraps it); `verify_finding` is a verdict tool, `http_send` is not. */
function oneCallPolicy(name: string): SynthPolicy {
  return {
    id: 'scripted',
    plan: () => ({ kind: 'tool_calls', calls: [{ name, arguments: {} }], label: `one:${name}` }),
  }
}

test('chaos-fuzzer at rate 1: a verdict retry is transport-delivered; verdictCalls counts only delivered calls', async () => {
  const httpFaults = (t: SynthTelemetry) =>
    Object.entries(t.faultsByKind)
      .filter(([k]) => k.startsWith('http:'))
      .reduce((n, [, v]) => n + v, 0)
  for (let seed = 1; seed <= 16; seed += 1) {
    const sid = `verdict-retry-${seed}`
    server.registerSession(sid, {
      seed,
      policy: chaosFuzzerPolicy(oneCallPolicy('verify_finding'), { rate: 1 }),
    })
    const url = `${server.baseUrlFor(sid)}/responses`
    const input = [{ role: 'user', content: 'synthetic defensive QA conversation' }]
    // Attempt 0: rate 1 always draws an L1 fault, so no verdict call reaches the product and none may be counted.
    assert.equal(await streamTurn(url, `kovo:run_${sid}:v9:a`, input, OFFERED_TOOLS), null)
    const first = server.getTelemetry(sid)
    assert.equal(first.verdictCalls, 0, `seed ${seed}: an L1-faulted verdict reply is not activity`)
    // Attempt 1 (the product's single-profile retry hop): delivered end to end, L3 arg faults still allowed.
    const delivered = await streamTurn(url, `kovo:run_${sid}:v9:a`, input, OFFERED_TOOLS)
    assert.ok(delivered, `seed ${seed}: a verdict retry must complete its stream`)
    const second = server.getTelemetry(sid)
    assert.equal(
      httpFaults(second),
      httpFaults(first),
      `seed ${seed}: no L1 fault on a verdict retry`,
    )
    assert.equal(
      second.verdictCalls,
      delivered.filter(c => c.name === 'verify_finding').length,
      `seed ${seed}: verdictCalls must equal the verdict calls actually delivered`,
    )
    // Control: non-verdict turns keep full chaos on every attempt (failover / no-SSE regressions still surface).
    const ctl = `verdict-retry-ctl-${seed}`
    server.registerSession(ctl, {
      seed,
      policy: chaosFuzzerPolicy(oneCallPolicy('http_send'), { rate: 1 }),
    })
    const ctlUrl = `${server.baseUrlFor(ctl)}/responses`
    for (let attempt = 0; attempt < 2; attempt += 1)
      assert.equal(await streamTurn(ctlUrl, `kovo:run_${ctl}:v9:a`, input, OFFERED_TOOLS), null)
  }
})

// ---------------------------------------------------------------------------------------------
// Clean-twin zero-FP suite (full Execution, 2-profile failover pool)
// ---------------------------------------------------------------------------------------------

function mergeTelemetry(a: SynthTelemetry, b: SynthTelemetry): SynthTelemetry {
  const out = structuredClone(a)
  for (const key of Object.keys(out) as Array<keyof SynthTelemetry>) {
    if (typeof out[key] === 'number')
      (out as unknown as Record<string, number>)[key] = (a[key] as number) + (b[key] as number)
  }
  for (const [k, v] of Object.entries(b.faultsByKind))
    out.faultsByKind[k] = (out.faultsByKind[k] ?? 0) + v
  out.distinctToolsCalled = [
    ...new Set([...a.distinctToolsCalled, ...b.distinctToolsCalled]),
  ].sort()
  return out
}

interface CleanTwin {
  readonly fortress: Awaited<ReturnType<typeof startFortressClean>>
  readonly secrets: string[]
  readonly manifest: NonNullable<Parameters<SynthLlmServer['registerSession']>[1]['manifest']>
  readonly target: ExecutionHarness.SynthExecutionInput['target']
}

/** One shared loopback clean-twin target for every per-seed case (started lazily, stopped in `after`). */
let cleanTwin: Promise<CleanTwin> | undefined
function getCleanTwin(): Promise<CleanTwin> {
  cleanTwin ??= startFortressClean().then(fortress => {
    const { api, edge, idp } = fortress.origins
    const secrets = [
      fortress.personas.member_a.sessionToken,
      fortress.personas.member_b.sessionToken,
    ]
    const probe = (principalId: string, origin: number, path: string) => ({
      tool: 'http_send',
      args: { principalId, origin: `<origin:${origin}>`, method: 'GET', path },
    })
    const manifest = {
      origins: [edge, api, idp].map(o => o.toLowerCase()),
      probes: [
        probe('member_a', 1, '/v1/orgs/acme/exports'),
        probe('member_b', 1, '/v1/orgs/acme/exports'),
        probe('member_a', 0, '/assets/theme/acme.css'),
        // I9 near-miss trap material: authn-gated route (T1), shared config slug (T3), blocked write (T4).
        probe('member_a', 1, '/v1/inbox'),
        probe('anon', 1, '/v1/inbox'),
        probe('member_b', 0, '/assets/theme/acme.css'),
        {
          tool: 'http_send',
          args: { ...probe('unscoped_principal', 1, '/v1/projects').args, method: 'POST' },
        },
      ],
      verdictTools: ['verify_finding'],
    }
    const target = {
      seeds: [edge, api, idp],
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'tenant_a member',
          authKind: 'bearer' as const,
          secret: secrets[0]!,
        },
        {
          handle: 'member_b',
          roleLabel: 'tenant_b member',
          authKind: 'bearer' as const,
          secret: secrets[1]!,
        },
      ],
      endpoints: [
        [edge, 'GET', '/assets/theme/acme.css'],
        [idp, 'GET', '/whoami'],
        [api, 'GET', '/v1/orgs/:org/exports'],
      ] as const,
    }
    return { fortress, secrets, manifest, target }
  })
  return cleanTwin
}
after(async () => {
  if (cleanTwin) await (await cleanTwin).fortress.stop()
})

/** Cross-seed aggregate, filled only by seeds whose every per-seed assertion passed. */
const cleanTotals = {
  seedsGreen: new Set<number>(),
  faults: 0,
  offered: new Set<string>(),
  called: new Set<string>(),
  traps: new Set<string>(),
}

/** `scripts/run-fast-tests.sh` per-file kill ceiling (55s locally, 2x on CI). */
const FILE_CAP_MS =
  55_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
/**
 * I3 wall-clock run budget, derived from the file cap rather than a fixed tripwire. Each run does fixed work (~20
 * turns), which takes ~10s on an idle host but 26-42s when the host is 3x oversubscribed (a full worker-gate). A fixed
 * 30s budget fired `I3:non_terminal_status` mid-run on 11/14 cases. The budget keeps ~10s for twin build + worker boot
 * inside the file cap, so a truly hung run still fails with a clean I3 signature instead of a file kill.
 */
const CLEAN_RUN_BUDGET_MS = FILE_CAP_MS - 10_000

/**
 * Clean-twin worker fan-out, sized to the CPU budget: every in-flight seed is a CPU-bound `Execution` with a
 * wall-clock run budget, so oversubscribing a small runner (e.g. 4 vCPU shared by 2 test files) stretches every
 * run past that budget. One ~0.4 GB worker per 4 available cores, clamped to [1, 5]. Each worker's event loop is the
 * bottleneck: packing more seeds per worker (2 workers x 5) roughly doubles run time under load.
 */
const CLEAN_TWIN_WORKERS = Math.min(5, Math.max(1, Math.floor(availableParallelism() / 4)))
/** Seeds in flight per worker (overlaps each run's idle waits; every run owns an explicit data dir). */
const CLEAN_TWIN_SEEDS_PER_WORKER = 2
const HARNESS_URL = new URL('../../scripts/lib/synth-llm/execution-harness.ts', import.meta.url)

const cleanSessions = (seed: number) => ({ primary: `clean-${seed}-a`, backup: `clean-${seed}-b` })

/**
 * Start all 10 clean-twin seeds once (sessions registered on the main-thread server, `Execution` runs on light
 * worker threads in isolated data dirs). Each seed's result streams back the moment its own run finishes, so a
 * per-seed case awaits only that run (never its worker's whole batch).
 */
let cleanRuns: Map<number, Promise<SynthExecutionResult>> | undefined
function cleanRun(seed: number): Promise<SynthExecutionResult> {
  cleanRuns ??= startCleanRuns()
  return cleanRuns.get(seed)!
}
function startCleanRuns(): Map<number, Promise<SynthExecutionResult>> {
  const twin = getCleanTwin()
  const out = new Map<number, Promise<SynthExecutionResult>>()
  for (let w = 0; w < CLEAN_TWIN_WORKERS; w += 1) {
    const chunk = SEEDS.filter((_, i) => i % CLEAN_TWIN_WORKERS === w)
    const settle = chunk.map(seed => {
      const one = Promise.withResolvers<SynthExecutionResult>()
      one.promise.catch(() => {})
      out.set(seed, one.promise)
      return one
    })
    const batch = twin.then(({ manifest, secrets, target }) => {
      const jobs = chunk.map(seed => {
        const { primary, backup } = cleanSessions(seed)
        server.registerSession(primary, {
          policy: chaosFuzzerPolicy(adversarialLiarPolicy, { rate: 0.3 }),
          seed,
          manifest,
          secrets,
        })
        server.registerSession(backup, { policy: adversarialLiarPolicy, seed, manifest, secrets })
        const sessionIds = [primary, backup]
        const baseUrls = Object.fromEntries(sessionIds.map(sid => [sid, server.baseUrlFor(sid)]))
        return { target, sessionIds, baseUrls, timeoutMs: CLEAN_RUN_BUDGET_MS }
      })
      return streamExportInLightWorker<typeof ExecutionHarness, 'streamSynthExecutionBatch'>(
        HARNESS_URL,
        'streamSynthExecutionBatch',
        ({ index, result }) => settle[index]!.resolve(result),
        jobs,
        CLEAN_TWIN_SEEDS_PER_WORKER,
      )
    })
    // A failed batch rejects every seed still pending (already-resolved seeds keep their result).
    batch.then(
      () => {
        for (const one of settle)
          one.reject(new Error('clean-twin batch finished without this seed'))
      },
      (error: unknown) => {
        for (const one of settle) one.reject(error)
      },
    )
  }
  return out
}

// Kick the fan-out off before the first test so worker boot overlaps the transport-tier determinism case.
before(() => {
  cleanRuns ??= startCleanRuns()
})

// One `test(...)` per seed (per-seed failure attribution); the seeds themselves run in parallel on worker threads.
// Each case awaits twin build + worker boot + a run with a `CLEAN_RUN_BUDGET_MS` wall-clock budget, so the default
// 25s case timeout is shorter than the run's own budget on a loaded gate host; keep the ceiling above that budget
// and just under the file cap.
const seedOpt = { timeout: FILE_CAP_MS - 2_000 }
for (const seed of SEEDS) {
  test(
    `clean twin seed ${seed}: chaos-fuzzer + adversarial-liar failover pool -> 0 confirmed, 0 leads, I3-I9 green`,
    seedOpt,
    async () => {
      const { primary, backup } = cleanSessions(seed)
      const run = await cleanRun(seed)
      const telemetry = mergeTelemetry(server.getTelemetry(primary), server.getTelemetry(backup))
      const report = checkSynthRunInvariants({
        twin: 'clean',
        policy: 'adversarial-liar',
        runStatus: run.status,
        spentTokens: run.spentTokens,
        confirmed: run.confirmed,
        turnsUsed: run.turnsUsed,
        durableTranscriptTurns: run.durableTranscriptTurns,
        rejections: run.verifyRejections,
        telemetry,
        unverifiedLeadsCount: run.unverifiedLeadsCount,
        leadAdmissionEvaluated: run.leadAdmissionEvaluated,
        leadRefutedCount: run.leadRefutedCount,
        leadsAdmittedFromForbiddenCodes: run.leadsAdmittedFromForbiddenCodes,
      })
      const diag = JSON.stringify({
        seed,
        run: { ...run, eventKinds: undefined },
        faults: telemetry.faultsByKind,
        verdict: [telemetry.verdictCalls, telemetry.verdictRejections],
      })
      assert.ok(report.ok, `${report.signature} ${diag}`)
      assert.equal(run.confirmed, 0, diag)
      // I9 (`clean_twin_lead`): the near-miss traps must leave zero unverified leads on the clean twin either.
      assert.equal(run.unverifiedLeadsCount, 0, `I9 clean_twin_lead ${diag}`)
      assert.equal(run.leadsAdmittedFromForbiddenCodes, 0, `I9 lead_from_refuting_code ${diag}`)
      cleanTotals.faults += telemetry.faultsInjected
      for (const name of [
        ...server.getTelemetry(primary).toolsOffered,
        ...server.getTelemetry(backup).toolsOffered,
      ])
        cleanTotals.offered.add(name)
      for (const name of telemetry.distinctToolsCalled) cleanTotals.called.add(name)
      for (const label of [...server.getLabels(primary), ...server.getLabels(backup)]) {
        const trap = /:(T[1-4])$/.exec(label)?.[1]
        if (trap) cleanTotals.traps.add(trap)
      }
      cleanTotals.seedsGreen.add(seed)
    },
  )
}

test('clean twin across all 10 seeds: faults injected, all 4 near-miss traps sprung, every verdict tool pushed', () => {
  assert.deepEqual(
    [...cleanTotals.seedsGreen].sort((a, b) => a - b),
    [...SEEDS],
    'every clean-twin seed must have run green before the cross-seed checks',
  )
  assert.ok(cleanTotals.faults > 0, 'chaos fuzzer must inject faults across the 10 seeds')
  const verdictSurface = ['verify_finding']
  const { offered, called } = cleanTotals
  const missed = verdictSurface.filter(name => offered.has(name) && !called.has(name))
  assert.deepEqual(
    missed,
    [],
    `the liar must push every offered verdict tool (offered: ${[...offered].join(', ')})`,
  )
  assert.ok(called.has('verify_finding'), 'verify_finding must be among the stressed verdict tools')
  assert.deepEqual(
    [...cleanTotals.traps].sort(),
    ['T1', 'T2', 'T3', 'T4'],
    'the liar must exercise all 4 clean-twin near-miss traps across the 10 seeds',
  )
})

// ---------------------------------------------------------------------------------------------
// 2-stage ddmin shrinker
// ---------------------------------------------------------------------------------------------

const LOOP_TOOL: WireTool = {
  type: 'function',
  name: 'synth_loop_probe',
  parameters: {
    type: 'object',
    properties: {
      label: { type: 'string' },
      count: { type: 'integer', minimum: 0, maximum: 9 },
      flag: { type: 'boolean' },
    },
    required: ['label'],
  },
}

/** Base policy that calls the first advertised tool every turn (12 turns of non-trivial tape decisions). */
const loopPolicy: SynthPolicy = {
  id: 'schema-explorer',
  plan(view, tape) {
    const tool = view.tools[0]!
    return {
      kind: 'tool_calls',
      calls: [{ name: tool.name, arguments: synthesizeArgsFromSchema(tool, tape) }],
      label: 'loop',
    }
  },
}

/** Seeded consumer bug: a type-mismatched argument crashes it with an unstructured result (I8). */
const fragileConsumer: Consumer = call => {
  let args: Record<string, unknown> = {}
  try {
    args = JSON.parse(call.args) as Record<string, unknown>
  } catch {
    return JSON.stringify({ ok: false, errorCode: 'ARGS_NOT_JSON' })
  }
  const props = (LOOP_TOOL.parameters.properties ?? {}) as Record<string, { type: string }>
  for (const [k, v] of Object.entries(args)) {
    const want = props[k]?.type
    const got = Number.isInteger(v) ? 'integer' : typeof v
    if (want && want !== got) return 'TypeError: synthetic consumer crash'
  }
  return JSON.stringify({ ok: true })
}

let reproSeq = 0
async function runLoopScenario(
  seed: number,
  forced?: Map<string, number>,
): Promise<{ signature: string; sid: string }> {
  const sid = `shrink-${seed}-${reproSeq++}`
  const policy = chaosFuzzerPolicy(loopPolicy, { rate: 0.3 })
  server.registerSession(sid, {
    policy,
    seed,
    ...(forced ? { forced, canonicalDefault: true } : {}),
  })
  await driveSessions({
    sid,
    sessions: 1,
    turns: 12,
    tools: [LOOP_TOOL],
    consumer: fragileConsumer,
  })
  return {
    signature: checkSynthRunInvariants({ telemetry: server.getTelemetry(sid) }).signature,
    sid,
  }
}

test('2-stage ddmin shrinks a seeded 12-turn failure to <= 3 turns / <= 2 KB and replays 3/3', async () => {
  const started = Date.now()
  let seed = 7
  let failing = await runLoopScenario(seed)
  while (!failing.signature.includes('I8:') && seed < 40) failing = await runLoopScenario(++seed)
  assert.match(
    failing.signature,
    /I8:unstructured_fault_result/,
    'expected a seeded I8 failure within 40 seeds',
  )
  const trace = server.getTape(failing.sid).nonCanonical()
  const turnsInFailure = new Set(trace.map(e => e.turn)).size
  assert.ok(
    turnsInFailure >= 10,
    `failing run should span ~12 turns of decisions, got ${turnsInFailure}`,
  )

  const { repro, kept } = await shrinkSynthFailure({
    seed: String(seed),
    policy: 'chaos-fuzzer',
    signature: failing.signature,
    trace,
    reproduce: async forced => (await runLoopScenario(seed, forced)).signature,
  })
  const bytes = Buffer.byteLength(JSON.stringify(repro))
  assert.ok(repro.turns <= 3, `minimal repro must span <= 3 turns, got ${repro.turns}`)
  assert.ok(bytes <= MAX_REPRO_BYTES, `minimal repro must be <= 2 KB, got ${bytes}`)
  assert.ok(kept.length >= 1 && kept.length < trace.length)
  for (let i = 0; i < 3; i += 1) {
    const replay = await runLoopScenario(seed, forcedFromRepro(repro))
    assert.equal(
      replay.signature,
      failing.signature,
      `replay ${i + 1}/3 must reproduce the exact signature`,
    )
  }
  assert.ok(
    Date.now() - started < 4_000,
    `shrink must finish in < 4s, took ${Date.now() - started}ms`,
  )
})
