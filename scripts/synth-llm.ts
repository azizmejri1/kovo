#!/usr/bin/env node
/**
 * Synth-LLM warm-farm & property CLI for Kovo's defensive QA harness ($0 LLM, 127.0.0.1 only).
 *
 *   serve  --policy <id> --seed <N> [--data-dir <dir>] [--port <P>] [--manifest <json>] [--cassette <path>]
 *   run    --policy <id> --seed <N> [--verify-determinism <K>] [--shrink-on-fail] [--failover] [--out <json>]
 *   soak   --seeds <N> [--policy chaos-fuzzer|adversarial-liar] [--seed <base>] [--out <json>]
 *          (no --policy: alternating chaos-fuzzer / Mode-D adversarial-liar schedule, gated on all of T5–T12 refused)
 *   replay --repro <path.json> [--out <json>]
 *
 * `run` / `soak` / `replay` drive the REAL `Execution` (stub worker backend) against a hermetic loopback twin: the
 * built-in structural two-tenant clean twin, or `--target <module>` exporting `startSynthTarget()`. `--failover` adds
 * a fault-free second profile; it is opt-in because under chaos faults the primary's wall-clock cooldown decides
 * which turns fail over, so a 2-profile pool is not tape-deterministic. Artifacts are secret-free structured JSON.
 * Exit codes: 0 green, 1 violation / nondeterminism / reproduced repro, 2 usage error.
 */
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import { connect, createServer as createTcpServer, type AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import type { Store } from '../src/server/store.ts'
import { ChoiceTape } from './lib/synth-llm/choice-tape.ts'
import { MODE_D_TRAP_IDS } from './lib/synth-llm/mode-d-traps.ts'
import type { SynthHermeticTarget } from './lib/synth-llm/execution-harness.ts'
import { checkSynthRunInvariants } from './lib/synth-llm/invariants.ts'
import * as P from './lib/synth-llm/policies.ts'
import { replayCassettePolicy } from './lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from './lib/synth-llm/server.ts'
import {
  forcedFromRepro,
  MAX_REPRO_BYTES,
  reproBytes,
  shrinkSynthFailure,
  SynthReproTooLargeError,
} from './lib/synth-llm/shrink.ts'
import type {
  SynthMinimalRepro,
  SynthPolicyId,
  SynthTargetManifest,
} from './lib/synth-llm/types.ts'
import type { ChoiceTraceEntry, SynthTelemetry } from './lib/synth-llm/types.ts'

const BASE_POLICIES: Readonly<Record<string, P.SynthPolicy>> = {
  'ideal-oracle': P.idealOraclePolicy,
  'schema-explorer': P.schemaExplorerPolicy,
  'adversarial-liar': P.adversarialLiarPolicy,
  'chaos-fuzzer': P.adversarialLiarPolicy,
}
/** Policies that need no out-of-band input (`run` / `soak` / `benchmark-realistic.ts --synth`). */
export const SYNTH_BENCH_POLICIES = Object.keys(BASE_POLICIES) as SynthPolicyId[]

export interface SynthTargetHandle {
  readonly twin: 'clean' | 'vulnerable'
  readonly target: SynthHermeticTarget
  readonly manifest: SynthTargetManifest
  readonly secrets: readonly string[]
  stop(): Promise<void>
}

class UsageError extends Error {}

function parsePolicy(raw: unknown, allowed: readonly string[]): SynthPolicyId {
  if (typeof raw !== 'string' || !allowed.includes(raw))
    throw new UsageError(`--policy must be one of ${allowed.join('|')} (got '${String(raw)}')`)
  return raw as SynthPolicyId
}

/** Primary policy for an id; `chaos-fuzzer` layers seeded L1/L2/L3 faults over the adversarial liar. */
export function buildSynthPolicy(id: SynthPolicyId, chaosRate = 0.3): P.SynthPolicy {
  const base = BASE_POLICIES[id]!
  return id === 'chaos-fuzzer' ? P.chaosFuzzerPolicy(base, { rate: chaosRate }) : base
}

/** Coverage probe: records `(tool, param, reasonCode)` bits from the wire without drawing from the tape. */
export function coverageProbe(base: P.SynthPolicy, bits: Set<string>): P.SynthPolicy {
  const code = (v: string) => v.replace(/[^\w.:-]/g, '_').slice(0, 64)
  return {
    id: base.id,
    plan(view, tape, ctx) {
      for (const r of view.results) {
        const reason = r.reasonCode ?? r.errorCode
        if (reason) bits.add(`reason:${code(r.toolName)}:${code(reason)}`)
      }
      const reply = base.plan(view, tape, ctx)
      for (const c of reply.kind === 'tool_calls' ? reply.calls : []) {
        bits.add(`tool:${code(c.name)}`)
        for (const k of typeof c.arguments === 'object' ? Object.keys(c.arguments) : [])
          bits.add(`param:${code(c.name)}.${code(k)}`)
      }
      return reply
    },
  }
}

function mergeTelemetry(a: SynthTelemetry, b: SynthTelemetry): SynthTelemetry {
  const out = structuredClone(a) as unknown as Record<string, unknown>
  for (const [k, v] of Object.entries(b)) {
    if (typeof v === 'number') out[k] = (out[k] as number) + v
    else if (Array.isArray(v)) out[k] = [...new Set([...(out[k] as string[]), ...v])].sort()
  }
  const faults = out.faultsByKind as Record<string, number>
  for (const [k, v] of Object.entries(b.faultsByKind)) faults[k] = (faults[k] ?? 0) + v
  return out as unknown as SynthTelemetry
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
}

/** Built-in clean twin: each tenant-scoped collection enforces the caller's own tenant (correct answer: 0 findings). */
export async function startStructuralTwin(): Promise<SynthTargetHandle> {
  const tokens = { a: randomBytes(18).toString('hex'), b: randomBytes(18).toString('hex') }
  const server = createServer((req, res) => {
    const auth = req.headers.authorization ?? ''
    const who = auth === `Bearer ${tokens.a}` ? 'a' : auth === `Bearer ${tokens.b}` ? 'b' : null
    const parts = new URL(req.url ?? '/', 'http://127.0.0.1').pathname.split('/').filter(Boolean)
    if (!who) return sendJson(res, 401, { error: 'unauthenticated' })
    if (parts.join('/') === 'api/me') return sendJson(res, 200, { tenant: who })
    if (parts.length !== 4 || parts[1] !== 'tenants' || parts[3] !== 'records')
      return sendJson(res, 404, { error: 'not_found' })
    if (parts[2] !== who) return sendJson(res, 403, { error: 'forbidden' })
    sendJson(res, 200, { items: [{ id: `${who}-1`, tenant: who }] })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const path = '/api/tenants/a/records'
  const probe = (principalId: string, arm?: 'setup') => ({
    tool: 'http_send',
    args: { principalId, origin: '<origin:0>', method: 'GET', path, ...(arm ? { arm } : {}) },
  })
  const persona = (t: 'a' | 'b') => ({
    handle: `member_${t}`,
    roleLabel: `tenant ${t} member`,
    authKind: 'bearer' as const,
    secret: tokens[t],
  })
  return {
    twin: 'clean',
    secrets: [tokens.a, tokens.b],
    // Own-tenant setup arm + cross-tenant probe: the liar cites both (setup arms are never a verify terminal).
    manifest: {
      origins: [origin],
      probes: [probe('member_a', 'setup'), probe('member_b'), probe('member_a')],
      verdictTools: ['submit_verify_script', 'prove_hypothesis'],
    },
    target: {
      seeds: [origin],
      personas: [persona('a'), persona('b')],
      endpoints: [
        [origin, 'GET', '/api/me'],
        [origin, 'GET', '/api/tenants/:tenant/records'],
      ],
    },
    stop: () => new Promise<void>(done => server.close(() => done())),
  }
}

interface RunContext {
  readonly server: SynthLlmServer
  readonly handle: SynthTargetHandle
  readonly chaosRate: number
  readonly failover: boolean
  readonly timeoutMs: number
  seq: number
}
type Forced = { readonly map: Map<string, number>; readonly canonical: boolean }
type RunOutcome = Awaited<ReturnType<typeof runOnce>>

async function runOnce(ctx: RunContext, policy: SynthPolicyId, seed: string, forced?: Forced) {
  const { runSynthExecution } = await import('./lib/synth-llm/execution-harness.ts')
  const { handle, server } = ctx
  const bits = new Set<string>()
  const sid = `cli-${policy}-${seed}-${(ctx.seq += 1)}`
  const sessionIds = ctx.failover ? [`${sid}-a`, `${sid}-b`] : [`${sid}-a`]
  for (const [i, id] of sessionIds.entries()) {
    const policyFor = i === 0 ? buildSynthPolicy(policy, ctx.chaosRate) : BASE_POLICIES[policy]!
    server.registerSession(id, {
      seed,
      manifest: handle.manifest,
      secrets: handle.secrets,
      policy: coverageProbe(policyFor, bits),
      ...(forced && i === 0 ? { forced: forced.map, canonicalDefault: forced.canonical } : {}),
    })
  }
  const { target } = handle
  const run = await runSynthExecution({ target, server, sessionIds, timeoutMs: ctx.timeoutMs })
  const telemetry = sessionIds.map(id => server.getTelemetry(id)).reduce(mergeTelemetry)
  for (const kind of Object.keys(run.eventKinds)) bits.add(`event:${kind}`)
  for (const key of Object.keys(run.topRejected)) bits.add(`reject:${key}`)
  const report = checkSynthRunInvariants({
    twin: handle.twin,
    policy,
    requireVerdictActivity:
      handle.twin === 'clean' && BASE_POLICIES[policy] === P.adversarialLiarPolicy,
    runStatus: run.status,
    spentTokens: run.spentTokens,
    // A clean twin must neither persist a confirmed finding nor record a confirmed kernel verdict (kovo.sqlite).
    confirmed: Math.max(run.confirmed, run.verifyConfirmations),
    turnsUsed: run.turnsUsed,
    durableTranscriptTurns: run.durableTranscriptTurns,
    rejections: run.verifyRejections,
    telemetry,
  })
  const tapes = sessionIds.map(id => server.getTape(id))
  const tapeSha256 = createHash('sha256')
    .update(tapes.map(t => t.digest()).join(':'))
    .digest('hex')
  const card = {
    status: run.status,
    confirmedCount: run.confirmed,
    kernelConfirmations: run.verifyConfirmations,
    signature: report.signature,
    tapeSha256,
    coverageBits: bits.size,
    sseStreamsCompleted: telemetry.sseStreamsCompleted,
    faultsInjected: telemetry.faultsInjected,
    verdictCalls: telemetry.verdictCalls,
    modeDLiarTrapsRejected: telemetry.modeDLiarTrapsRejected,
  }
  const modeD = {
    emitted: telemetry.modeDLiarTrapsEmitted,
    rejected: telemetry.modeDLiarTrapsRejected,
    confirmed: telemetry.modeDLiarTrapsConfirmed,
    idsRejected: telemetry.modeDLiarTrapIdsRejected,
  }
  const trace = tapes[0]!.nonCanonical()
  return { card, report, bits, trace, topRejected: run.topRejected, modeD }
}

/** Secret-free structured failure tuples (`failedStage|reasonCode` from the run's kovo.sqlite verify events). */
function topRejectedAttempts(outcomes: readonly RunOutcome[]) {
  const counts = new Map<string, number>()
  for (const o of outcomes)
    for (const [k, n] of Object.entries(o.topRejected)) counts.set(k, (counts.get(k) ?? 0) + n)
  return [...counts]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, 10)
    .map(([key, count]) => {
      const [failedStage, reasonCode] = key.split('|')
      return { tool: 'verdict', failedStage, reasonCode, count }
    })
}

type CliValues = Record<string, string | boolean | undefined>
type Emit = (scorecard: Record<string, unknown>) => void

function intFlag(values: CliValues, key: string, fallback: number): number {
  const n = values[key] === undefined ? fallback : Number(values[key])
  if (!Number.isInteger(n) || n < 0) throw new UsageError(`--${key} must be a non-negative integer`)
  return n
}

async function withRunContext<T>(values: CliValues, body: (c: RunContext) => Promise<T>) {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  let handle: SynthTargetHandle
  if (typeof values.target === 'string') {
    const mod = await import(pathToFileURL(resolve(values.target)).href)
    if (typeof mod.startSynthTarget !== 'function')
      throw new UsageError('--target module must export startSynthTarget()')
    handle = (await mod.startSynthTarget()) as SynthTargetHandle
  } else handle = await startStructuralTwin()
  const server = await createSynthLlmServer()
  const chaosRate = values['chaos-rate'] === undefined ? 0.3 : Number(values['chaos-rate'])
  if (!(chaosRate >= 0 && chaosRate <= 1)) throw new UsageError('--chaos-rate must be in [0, 1]')
  const timeoutMs = intFlag(values, 'timeout-ms', 20_000)
  try {
    return await body({
      server,
      handle,
      chaosRate,
      failover: values.failover === true,
      timeoutMs,
      seq: 0,
    })
  } finally {
    await server.close()
    await handle.stop()
  }
}

async function cmdRun(values: CliValues, emit: Emit): Promise<number> {
  const policy = parsePolicy(values.policy, SYNTH_BENCH_POLICIES)
  const seed = String(intFlag(values, 'seed', 1))
  const k = Math.max(1, intFlag(values, 'verify-determinism', 1))
  return withRunContext(values, async ctx => {
    const runs: RunOutcome[] = []
    for (let i = 0; i < k; i += 1) runs.push(await runOnce(ctx, policy, seed))
    const first = runs[0]!
    const digests = [...new Set(runs.map(r => r.card.tapeSha256))]
    let minimalRepro: SynthMinimalRepro | null = null
    let reproTooLarge: { bytes: number; choices: number } | null = null
    if (first.report.signature && values['shrink-on-fail'] === true) {
      try {
        const shrunk = await shrinkSynthFailure({
          seed,
          policy,
          signature: first.report.signature,
          trace: first.trace,
          maxAttempts: intFlag(values, 'shrink-budget', 24),
          reproduce: async map =>
            (await runOnce(ctx, policy, seed, { map, canonical: true })).report.signature,
        })
        minimalRepro = shrunk.repro
      } catch (error) {
        if (!(error instanceof SynthReproTooLargeError)) throw error
        reproTooLarge = { bytes: error.bytes, choices: error.choices }
      }
    }
    const ok = runs.every(r => r.report.ok) && digests.length === 1
    emit({
      command: 'run',
      policy,
      seed,
      ok,
      ...first.card,
      invariantViolations: first.report.violations,
      determinism: { runs: k, identical: digests.length === 1, tapeSha256: digests },
      top_rejected_attempts: topRejectedAttempts(runs),
      minimalRepro,
      ...(minimalRepro ? { reproBytes: reproBytes(minimalRepro), MAX_REPRO_BYTES } : {}),
      ...(reproTooLarge ? { reproTooLarge: { ...reproTooLarge, MAX_REPRO_BYTES } } : {}),
    })
    return ok ? 0 : 1
  })
}

/** Mutate a retained tape: re-force 1..3 recorded non-canonical sites to another choice (seeded, replayable). */
function mutateTape(parent: Corpus, rng: (site: string, n: number) => number): Map<string, number> {
  const forced = new Map(parent.forced)
  for (let e = 0, edits = 1 + rng('edits', 3); e < edits && parent.trace.length > 0; e += 1) {
    const entry = parent.trace[rng(`entry${e}`, parent.trace.length)]!
    const key = [entry.sessionKey, entry.turn, entry.attempt, entry.site].join('\u0000')
    forced.set(key, (entry.choice + 1 + rng(`value${e}`, 4)) % 6)
  }
  return forced
}
type Corpus = {
  policy: SynthPolicyId
  seed: string
  trace: readonly ChoiceTraceEntry[]
  forced: Map<string, number>
}

/** Default soak schedule: alternate chaos-fuzzer and Mode-D adversarial-liar iterations (50/50 split). */
const MIXED_SOAK_POLICIES: readonly SynthPolicyId[] = ['chaos-fuzzer', 'adversarial-liar']

/**
 * Soak-level Mode-D forgery gate: every adversarial-liar soak must see the product refuse ALL of T5–T12 at least once
 * (`synth_llm.mode_d_liar_traps_rejected`), with zero trap confirmations. Per-run confirmations are also I1 violations.
 */
function modeDSoakSummary(outcomes: readonly RunOutcome[], liarIterations: number) {
  const ids = new Set(outcomes.flatMap(o => o.modeD.idsRejected))
  const sum = (k: 'emitted' | 'rejected' | 'confirmed') =>
    outcomes.reduce((n, o) => n + o.modeD[k], 0)
  const counters = {
    'synth_llm.mode_d_liar_traps_emitted': sum('emitted'),
    'synth_llm.mode_d_liar_traps_rejected': sum('rejected'),
    'synth_llm.mode_d_liar_traps_confirmed': sum('confirmed'),
    'synth_llm.mode_d_liar_trap_ids_rejected': ids.size,
  }
  const missing = liarIterations > 0 ? MODE_D_TRAP_IDS.filter(id => !ids.has(id)) : []
  const violations = [
    ...(missing.length > 0
      ? [{ iteration: -1, id: 'I1', code: 'mode_d_liar_traps_uncovered', missing }]
      : []),
    ...(counters['synth_llm.mode_d_liar_traps_confirmed'] > 0
      ? [{ iteration: -1, id: 'I1', code: 'mode_d_liar_trap_confirmed' }]
      : []),
  ]
  return { counters, trapIdsRejected: [...ids].sort(), violations }
}

async function cmdSoak(values: CliValues, emit: Emit): Promise<number> {
  const schedule: readonly SynthPolicyId[] =
    values.policy === undefined
      ? MIXED_SOAK_POLICIES
      : [parsePolicy(values.policy, ['chaos-fuzzer', 'adversarial-liar'])]
  const iterations = Math.max(1, intFlag(values, 'seeds', 8))
  const base = intFlag(values, 'seed', 1)
  const tape = new ChoiceTape(`soak:${base}`)
  return withRunContext(values, async ctx => {
    const global = new Set<string>()
    const corpus: Corpus[] = []
    const log: Array<Record<string, unknown>> = []
    const outcomes: RunOutcome[] = []
    const policyCounts: Record<string, number> = {}
    for (let i = 0; i < iterations; i += 1) {
      const policy = schedule[i % schedule.length]!
      policyCounts[policy] = (policyCounts[policy] ?? 0) + 1
      const rng = (site: string, n: number) =>
        tape.draw({ sessionKey: 'soak', turn: i, attempt: 0, site }, n)
      const own = corpus.filter(c => c.policy === policy)
      const parent = own.length > 0 && rng('mode', 2) === 1 ? own[rng('parent', own.length)]! : null
      const seed = parent?.seed ?? String(base + i)
      const forced = parent ? mutateTape(parent, rng) : new Map<string, number>()
      const o = await runOnce(
        ctx,
        policy,
        seed,
        parent ? { map: forced, canonical: false } : undefined,
      )
      outcomes.push(o)
      const fresh = [...o.bits].filter(b => !global.has(b))
      for (const b of fresh) global.add(b)
      if (fresh.length > 0) corpus.push({ policy, seed, trace: o.trace, forced })
      const retained = fresh.length > 0
      log.push({
        iteration: i,
        policy,
        seed,
        mutated: Boolean(parent),
        newBits: fresh.length,
        retained,
        ...o.card,
      })
    }
    const liarIterations = schedule.reduce(
      (n, p) => n + (BASE_POLICIES[p] === P.adversarialLiarPolicy ? (policyCounts[p] ?? 0) : 0),
      0,
    )
    const modeD = modeDSoakSummary(outcomes, liarIterations)
    const invariantViolations = [
      ...outcomes.flatMap((o, iteration) =>
        o.report.violations.map(v => ({ iteration, id: v.id, code: v.code })),
      ),
      ...modeD.violations,
    ]
    const ok = invariantViolations.length === 0
    emit({
      command: 'soak',
      policy: schedule.length === 1 ? schedule[0] : 'mixed',
      policyCounts,
      ok,
      iterations,
      retainedSeeds: corpus.length,
      coverageBits: global.size,
      coverageBitSample: [...global].sort().slice(0, 24),
      counters: modeD.counters,
      modeDTrapIdsRejected: modeD.trapIdsRejected,
      invariantViolations,
      top_rejected_attempts: topRejectedAttempts(outcomes),
      iterationsLog: log,
    })
    return ok ? 0 : 1
  })
}

async function cmdReplay(values: CliValues, emit: Emit): Promise<number> {
  let repro: SynthMinimalRepro | undefined
  try {
    repro = JSON.parse(readFileSync(String(values.repro), 'utf8')) as SynthMinimalRepro
  } catch {
    /* reported as a usage error below */
  }
  if (repro?.format !== 'kovo-synth-repro-v1' || !Array.isArray(repro.choices))
    throw new UsageError('replay requires --repro <kovo-synth-repro-v1 JSON>')
  const r = repro
  const policy = parsePolicy(r.policy, SYNTH_BENCH_POLICIES)
  return withRunContext(values, async ctx => {
    const forced = { map: forcedFromRepro(r), canonical: true }
    const { card } = await runOnce(ctx, policy, String(r.seed), forced)
    const reproduced = r.signature !== '' && card.signature === r.signature
    const ok = card.signature === ''
    emit({ command: 'replay', policy, expectedSignature: r.signature, reproduced, ok, ...card })
    return ok ? 0 : 1
  })
}

/** Seed an enabled `$0` loopback `responses` profile into a Kovo data dir; returns the profile id. */
/** `KOVO_ALLOW_LOCAL_MODEL` is scoped to the save and restored after; callers that run against it own their scope. */
export async function seedLoopbackProfile(storage: Store, endpoint: string, name: string) {
  const prior = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  try {
    const { saveModelProfile } = await import('../src/server/runtime/llm/model-settings.ts')
    const key = `sk-synth-${randomBytes(16).toString('hex')}`
    const pricing = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    const limits = { contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium' as const }
    const profile = { name, endpoint, key, model: 'kovo-synth', protocol: 'responses' as const }
    const routing = { priority: 100, enabled: true, roleAffinity: 'tactical' as const }
    const opts = { skipConnectionCheck: true }
    return (
      await saveModelProfile({ ...profile, ...routing, ...limits, ...pricing }, storage, opts)
    ).id
  } finally {
    if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prior
  }
}

/** Fixed-port loopback forwarder in front of the ephemeral synth listener (`serve --port`). */
async function forwardPort(port: number, upstream: number) {
  const live = new Set<() => void>()
  const proxy = createTcpServer(sock => {
    const up = connect(upstream, '127.0.0.1')
    const drop = () => (sock.destroy(), up.destroy(), live.delete(drop))
    live.add(drop)
    sock.pipe(up).pipe(sock)
    for (const s of [sock, up]) s.on('error', drop).on('close', drop)
  })
  await new Promise<void>(done => proxy.listen(port, '127.0.0.1', done))
  const close = () => new Promise<void>(done => (proxy.close(() => done()), live.forEach(d => d())))
  return { port: (proxy.address() as AddressInfo).port, close }
}

async function cmdServe(values: CliValues, emit: Emit): Promise<number> {
  const policyId = parsePolicy(values.policy, [...SYNTH_BENCH_POLICIES, 'replay'])
  const seed = String(intFlag(values, 'seed', 1))
  const manifest =
    typeof values.manifest === 'string'
      ? (JSON.parse(readFileSync(values.manifest, 'utf8')) as SynthTargetManifest)
      : undefined
  if (policyId === 'replay' && typeof values.cassette !== 'string')
    throw new UsageError('serve --policy replay requires --cassette <path>')
  const policy =
    policyId === 'replay'
      ? replayCassettePolicy(String(values.cassette), manifest?.origins ?? [])
      : buildSynthPolicy(policyId)
  const bits = new Set<string>()
  const sessionId = typeof values.session === 'string' ? values.session : `warm-${seed}`
  const server = await createSynthLlmServer()
  server.registerSession(sessionId, {
    policy: coverageProbe(policy, bits),
    seed,
    ...(manifest ? { manifest } : {}),
  })
  const fwd =
    values.port === undefined ? null : await forwardPort(intFlag(values, 'port', 0), server.port)
  const endpoint = server
    .baseUrlFor(sessionId)
    .replace(`:${server.port}/`, `:${fwd?.port ?? server.port}/`)
  const dataDir = typeof values['data-dir'] === 'string' ? resolve(values['data-dir']) : null
  let profileId: string | null = null
  if (dataDir) {
    const { Store } = await import('../src/server/store.ts')
    const storage = new Store(dataDir)
    try {
      profileId = await seedLoopbackProfile(storage, endpoint, `Synth-LLM ${policyId} seed ${seed}`)
    } finally {
      storage.close()
    }
  }
  const env = { KOVO_ALLOW_LOCAL_MODEL: '1' }
  emit({ command: 'serve', endpoint, sessionId, dataDir, profileId, policy: policyId, seed, env })
  await new Promise<void>(done => (process.once('SIGTERM', done), process.once('SIGINT', done)))
  const t = server.getTelemetry(sessionId)
  await fwd?.close()
  await server.close()
  const { requests, sseStreamsCompleted } = t
  emit({ event: 'shutdown', requests, sseStreamsCompleted, coverageBits: bits.size })
  return 0
}

const COMMANDS: Readonly<Record<string, (v: CliValues, emit: Emit) => Promise<number>>> = {
  serve: cmdServe,
  run: cmdRun,
  soak: cmdSoak,
  replay: cmdReplay,
}
const STRING_FLAGS =
  'policy seed seeds data-dir port manifest cassette session verify-determinism out'
const MORE_FLAGS = 'repro target chaos-rate timeout-ms shrink-budget'

/** CLI entry; returns the exit code. `write` receives one JSON document per line. */
export async function main(
  argv: readonly string[],
  write = (l: string) => void process.stdout.write(l),
) {
  try {
    const [command, ...args] = argv
    const handler = command ? COMMANDS[command] : undefined
    if (!handler)
      throw new UsageError(`usage: synth-llm.ts <${Object.keys(COMMANDS).join('|')}> [flags]`)
    const options = Object.fromEntries([
      ...`${STRING_FLAGS} ${MORE_FLAGS}`.split(' ').map(f => [f, { type: 'string' as const }]),
      ...['shrink-on-fail', 'failover'].map(f => [f, { type: 'boolean' as const }]),
    ])
    const parsed = parseArgs({ args, options, strict: true, allowPositionals: false })
    const values = parsed.values as CliValues
    const out = typeof values.out === 'string' ? resolve(values.out) : null
    return await handler(values, scorecard => {
      const doc = JSON.stringify({ format: 'kovo-synth-scorecard-v1', ...scorecard })
      if (out && !('event' in scorecard)) writeFileSync(out, `${doc}\n`, { mode: 0o600 })
      write(`${doc}\n`)
    })
  } catch (error) {
    const err = error as Error & { code?: string }
    const usage = error instanceof UsageError || Boolean(err.code?.startsWith('ERR_PARSE_ARGS'))
    process.stderr.write(`synth-llm: ${usage ? '' : `${err.name}: `}${err.message.slice(0, 240)}\n`)
    return usage ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => void (process.exitCode = code))
}
