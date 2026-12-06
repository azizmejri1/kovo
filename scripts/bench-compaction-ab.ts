#!/usr/bin/env node
/**
 * Compaction / KV-cache A/B bench (C22 Wave 0) — defensive QA instrumentation for Kovo's own LLM runtime.
 *
 *   --stage wire [--turns 80] [--seed 7] [--cassettes <file|dir>] [--arms a,b]   ($0, <15s)
 *     Replays a deterministic synthetic deep-audit tape (and/or `kovo-v9-cassette-v1` cassettes) across arms against
 *     the Synth-LLM server in `realistic-kv` mode; prints one structured JSON scorecard per arm.
 *   --stage live --target <app> [--arms 128000,200000,400000] [--seeds 1,2] [--db <kovo.sqlite>] [--run-ids a,b]
 *     Paired live-runner scaffold: plans the cells and summarizes secret-free per-run aggregates from `kovo.sqlite`.
 *   --stage live --dirs 128K=<dir1>,200K=<dir2>,400K=<dir3>
 *     Paired warm-farm A/B scorecard: reads each arm dir's `data/kovo.sqlite` (+ optional `scorecard.json`) and prints
 *     one secret-free comparison table plus a `winner` (>= 88% KV-cache hit rate, 0 overflows, most confirmed, then
 *     lowest cost). Arms are applied per run via the model profile's existing `contextWindow` field (clamped by
 *     `resolveProfileContextWindow`); the compaction trigger can be tuned with the existing numeric
 *     `KOVO_WORKING_SET_COMPACT_TOKENS` budget override. No pipeline flag is involved.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { loadCassetteFile } from '../src/server/engine/cassette.ts'
import type { SynthPolicy } from './lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from './lib/synth-llm/server.ts'
import type { JsonRecord } from './lib/synth-llm/types.ts'

const TAG = 'bench-compaction-ab'
const CHARS_PER_TOKEN = 4
/** Nominal USD per 1M tokens (comparative only; the A/B delta matters, not the absolute figure). */
const PRICE = { input: 0.3, cached: 0.03, write: 0.375, output: 1.2 }
const CROSSING_TOKENS = 128_000
/** Bounded overflow self-heal attempts per turn (fold, then clip the newest oversized tool output). */
const OVERFLOW_RETRY_ATTEMPTS = 3

export interface ArmSpec {
  readonly id: string
  /** Simulated provider context window. */
  readonly windowTokens: number
  /** Legacy turn-window compaction (`swarm-worker` 24-turn window, 4-turn fold chunk). */
  readonly legacyTurns?: number
}

export const WIRE_ARMS: readonly ArmSpec[] = [
  { id: 'legacy-24t', windowTokens: 128_000, legacyTurns: 24 },
  { id: '32K', windowTokens: 32_000 },
  { id: '64K', windowTokens: 64_000 },
  { id: '128K', windowTokens: 128_000 },
  { id: '200K', windowTokens: 200_000 },
  { id: '400K', windowTokens: 400_000 },
]

export interface TapeTurn {
  readonly tool: string
  readonly args: JsonRecord
  readonly output: string
  readonly citations: readonly string[]
}

export type ArmScorecard = Awaited<ReturnType<typeof runWireArm>>

/** Deterministic LCG (Numerical Recipes constants); quality is irrelevant, reproducibility is the point. */
function prng(seed: number): () => number {
  let a = seed >>> 0
  return () => (a = (Math.imul(a, 1664525) + 1013904223) >>> 0) / 4294967296
}

/** Benign, structural filler: exchange citations + JSON-ish field rows (no probe strings). */
type Rand = () => number
function syntheticOutput(
  rand: Rand,
  turn: number,
  chars: number,
): { text: string; cites: string[] } {
  const cites = Array.from({ length: 1 + Math.floor(rand() * 3) }, (_, k) => `ex_${turn}_${k}`)
  // Only the primary citation sits in the headline; secondary citations live in the body (lost when folded).
  const rows: string[] = [`status=200 exchange=${cites[0]}`]
  for (const c of cites.slice(1)) rows.push(`related exchange=${c}`)
  let size = rows.join('\n').length
  for (let i = 0; size < chars; i++) {
    const row = `row ${i}: field_${Math.floor(rand() * 1e6)}=value_${Math.floor(rand() * 1e9)}`
    rows.push(row)
    size += row.length + 1
  }
  return { text: rows.join('\n'), cites }
}

/** Deterministic deep-audit tape: mostly small reads, periodic large listings, rare very large dumps. */
export function syntheticTape(turns: number, seed: number): TapeTurn[] {
  const rand = prng(seed)
  return Array.from({ length: turns }, (_, t) => {
    const chars = t % 13 === 12 ? 120_000 : t % 7 === 6 ? 40_000 : 600 + Math.floor(rand() * 2400)
    const { text, cites } = syntheticOutput(rand, t, chars)
    const tool = TOOL_NAMES[t % TOOL_NAMES.length]!
    return { tool, args: { step: t, query: `q${t}` }, output: text, citations: cites }
  })
}

/** Cassette turns -> tape turns (recorded assistant calls + deterministic synthetic tool outputs). */
export function cassetteTape(path: string, seed: number): TapeTurn[] {
  const files = statSync(path).isDirectory()
    ? readdirSync(path)
        .filter(f => f.endsWith('.jsonl'))
        .sort()
        .map(f => join(path, f))
    : [path]
  const rand = prng(seed)
  const out: TapeTurn[] = []
  for (const file of files) {
    for (const e of loadCassetteFile(file).entries) {
      for (const call of e.toolCalls) {
        const { text, cites } = syntheticOutput(rand, out.length, 600 + Math.floor(rand() * 6000))
        const args = (call.arguments ?? {}) as JsonRecord
        out.push({ tool: call.name, args, output: text, citations: cites })
      }
    }
  }
  return out
}

const TOOL_NAMES = ['http_send', 'repo_search', 'read_file', 'list_endpoints']
const PARAMS = {
  type: 'object',
  properties: { step: { type: 'number' }, query: { type: 'string' } },
}
const TOOLS = TOOL_NAMES.map(name => ({ type: 'function', name, parameters: PARAMS }))
const INSTRUCTIONS = 'You are a defensive QA auditor. '.repeat(120)
const TASK = { role: 'user', content: 'Audit the authorized benchmark target and cite exchanges.' }

const tok = (s: string): number => Math.ceil(s.length / CHARS_PER_TOKEN)
const headline = (t: TapeTurn, i: number): string =>
  `- t${i} ${t.tool} -> ${t.output.split('\n')[0]!.slice(0, 120)}`

interface Ctx {
  digest: string[]
  live: Array<{ idx: number; turn: TapeTurn; output: string }>
}

function buildBody(arm: ArmSpec, ctx: Ctx): JsonRecord {
  const input: JsonRecord[] = [TASK]
  if (ctx.digest.length > 0)
    input.push({ role: 'user', content: `Earlier turns (folded):\n${ctx.digest.join('\n')}` })
  for (const { idx, turn, output } of ctx.live) {
    const callId = `call_${idx}`
    const args = JSON.stringify(turn.args)
    input.push({ type: 'function_call', call_id: callId, name: turn.tool, arguments: args })
    input.push({ type: 'function_call_output', call_id: callId, output })
  }
  const head = { model: 'kovo-synth', instructions: INSTRUCTIONS, tools: TOOLS }
  return { ...head, input, stream: false, prompt_cache_key: `bench:${arm.id}` }
}

/** Fold the oldest `n` live turns into digest headlines (digest bounded to 10% of the window, oldest first). */
function fold(ctx: Ctx, n: number, arm: ArmSpec): void {
  const gone = ctx.live.splice(0, Math.max(1, n))
  ctx.digest.push(...gone.map(g => headline(g.turn, g.idx)))
  const budgetChars = arm.windowTokens * CHARS_PER_TOKEN * 0.1
  while (ctx.digest.length > 1 && ctx.digest.join('\n').length > budgetChars) ctx.digest.shift()
}

const estimate = (ctx: Ctx): number =>
  tok(INSTRUCTIONS) +
  tok(ctx.digest.join('\n')) +
  ctx.live.reduce((a, l) => a + tok(l.output) + 24, 0)

async function post(url: string, body: JsonRecord): Promise<{ status: number; json: JsonRecord }> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { status: res.status, json: (await res.json()) as JsonRecord }
}

const silentPolicy: SynthPolicy = {
  id: 'scripted',
  plan: () => ({ kind: 'text', text: 'ack', label: 'bench:ack' }),
}

export async function runWireArm(server: SynthLlmServer, arm: ArmSpec, tape: readonly TapeTurn[]) {
  const sid = `bench-${arm.id}`
  server.registerSession(sid, {
    policy: silentPolicy,
    seed: arm.id,
    realisticKv: { contextWindowTokens: arm.windowTokens },
  })
  const url = `${server.baseUrlFor(sid)}/responses`
  const ctx: Ctx = { digest: [], live: [] }
  let folds = 0
  let crossings = 0
  let outputTokens = 0
  let requests = 0
  for (let i = 0; i < tape.length; i++) {
    ctx.live.push({ idx: i, turn: tape[i]!, output: tape[i]!.output })
    if (arm.legacyTurns !== undefined && ctx.live.length > arm.legacyTurns) {
      fold(ctx, 4, arm)
      folds += 1
    } else if (arm.legacyTurns === undefined && estimate(ctx) > arm.windowTokens * 0.8) {
      while (ctx.live.length > 1 && estimate(ctx) > arm.windowTokens * 0.5) fold(ctx, 4, arm)
      folds += 1
    }
    for (let attempt = 0; attempt < OVERFLOW_RETRY_ATTEMPTS; attempt++) {
      const res = await post(url, buildBody(arm, ctx))
      requests += 1
      if (res.status === 200) {
        const usage = (res.json.usage ?? {}) as JsonRecord
        outputTokens += Number(usage.output_tokens ?? 0)
        if (Number(usage.input_tokens ?? 0) > CROSSING_TOKENS) crossings += 1
        break
      }
      // Overflow self-heal: fold everything but the newest turn, then clip the newest oversized output.
      if (ctx.live.length > 1) {
        fold(ctx, ctx.live.length - 1, arm)
        folds += 1
      } else {
        const last = ctx.live[0]!
        last.output = last.output.slice(0, Math.floor(arm.windowTokens * CHARS_PER_TOKEN * 0.5))
      }
    }
  }
  const kv = server.getTelemetry(sid).kv!
  const context = JSON.stringify(buildBody(arm, ctx).input)
  const cites = tape.flatMap(t => t.citations)
  const retained = cites.filter(c => context.includes(c)).length
  const uncached = kv.inputTokens - kv.cachedInputTokens - kv.cacheWriteInputTokens
  const usd =
    (uncached * PRICE.input +
      kv.cachedInputTokens * PRICE.cached +
      kv.cacheWriteInputTokens * PRICE.write +
      outputTokens * PRICE.output) /
    1e6
  const ok = requests - kv.overflowErrors
  const r4 = (x: number): number => Math.round(x * 1e4) / 1e4
  return {
    arm: arm.id,
    windowTokens: arm.windowTokens,
    requests,
    cacheHitRate: r4(kv.inputTokens > 0 ? kv.cachedInputTokens / kv.inputTokens : 0),
    inputTokens: kv.inputTokens,
    cachedInputTokens: kv.cachedInputTokens,
    cacheWriteInputTokens: kv.cacheWriteInputTokens,
    outputTokens,
    folds,
    prefixInvalidations: kv.prefixInvalidations,
    overflowErrors: kv.overflowErrors,
    citationRetentionRate: r4(cites.length > 0 ? retained / cites.length : 1),
    crossingRate128k: r4(ok > 0 ? crossings / ok : 0),
    estimatedUsd: Math.round(usd * 1e6) / 1e6,
  }
}

export async function runWireStage(opts: {
  turns?: number
  seed?: number
  cassettes?: string
  arms?: readonly string[]
}): Promise<{ stage: 'wire'; tapeTurns: number; arms: ArmScorecard[] }> {
  const seed = opts.seed ?? 7
  const tape = [
    ...(opts.cassettes ? cassetteTape(opts.cassettes, seed) : []),
    ...(opts.cassettes && opts.turns === undefined ? [] : syntheticTape(opts.turns ?? 80, seed)),
  ]
  const arms = opts.arms ? WIRE_ARMS.filter(a => opts.arms!.includes(a.id)) : WIRE_ARMS
  const server = await createSynthLlmServer()
  try {
    const out: ArmScorecard[] = []
    for (const arm of arms) out.push(await runWireArm(server, arm, tape))
    return { stage: 'wire', tapeTurns: tape.length, arms: out }
  } finally {
    await server.close()
  }
}

/** Secret-free per-run aggregates from a local `kovo.sqlite` (columns only; never bodies, prompts, or messages). */
export async function runLiveStage(opts: {
  target: string
  arms: readonly number[]
  seeds: readonly number[]
  db?: string
  runIds?: readonly string[]
}): Promise<JsonRecord> {
  const cells = opts.arms.flatMap(arm =>
    opts.seeds.map(seed => ({ target: opts.target, arm, seed })),
  )
  // The arm is applied as the model profile's context window; the kovo-bench invocation itself is arm-agnostic.
  const plan = cells.map(c => ({
    ...c,
    contextWindowTokens: c.arm,
    command: `kovo-bench run --suite mechanism-kit --target ${c.target} --mode agentic --profile-filter OpenRouter`,
  }))
  if (!opts.db || !existsSync(opts.db))
    return { stage: 'live', target: opts.target, plan, runs: [] }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(opts.db, { readOnly: true })
  const rows = (sql: string, ...p: Array<string | number>): JsonRecord[] =>
    db.prepare(sql).all(...p) as JsonRecord[]
  try {
    const recent = rows('SELECT id FROM runs ORDER BY rowid DESC LIMIT ?', cells.length)
    const ids = opts.runIds?.length ? opts.runIds : recent.map(r => String(r.id))
    const runs = ids.map(id => {
      const run = rows('SELECT status, spent_usd FROM runs WHERE id = ?', id)[0]
      const confirmedSql = `SELECT COUNT(*) AS n FROM findings WHERE run_id = ? AND json_extract(finding, '$.status') = 'confirmed'`
      const confirmed = Number(rows(confirmedSql, id)[0]?.n ?? 0)
      const spentUsd = run ? Number(run.spent_usd) : null
      // Structural numeric fields only, from event `detail` JSON (absent -> null, never guessed).
      const nums = (key: string): number[] =>
        rows(
          `SELECT json_extract(detail, '$.${key}') AS v FROM events WHERE run_id = ? AND json_valid(detail) AND v IS NOT NULL`,
          id,
        ).map(r => Number(r.v))
      const sum = (xs: number[]): number | null =>
        xs.length ? xs.reduce((a, b) => a + b, 0) : null
      const input = sum(nums('inputTokens'))
      const lat = nums('latencyMs').sort((a, b) => a - b)
      const quart = Math.ceil(lat.length / 4)
      const p95 = (xs: number[]): number | null =>
        xs.length ? xs[Math.floor(0.95 * (xs.length - 1))]! : null
      return {
        runId: id,
        status: run?.status ?? null,
        confirmed,
        spentUsd,
        usdPerConfirmed: spentUsd !== null && confirmed > 0 ? spentUsd / confirmed : null,
        kvCacheHitRate: input ? (sum(nums('cachedInputTokens')) ?? 0) / input : null,
        p95TurnLatencyMsByQuartile: [0, 1, 2, 3].map(q =>
          p95(lat.slice(q * quart, (q + 1) * quart)),
        ),
        amnesiaRereads: sum(nums('amnesiaRereads')),
        // Recall / clean-twin FP need the paired twin run ids; filled by the kovo-bench report, never guessed here.
        cleanTwinFp: null,
      }
    })
    return { stage: 'live', target: opts.target, plan, runs }
  } finally {
    db.close()
  }
}

/** Winner gate for the paired live A/B (C22 Stage-B acceptance: KV-cache reuse floor, zero context overflows). */
export const LIVE_AB_GATE = Object.freeze({ minKvCacheHitRatePct: 88, maxOverflowErrors: 0 })

export interface LiveArmRow {
  arm: string
  contextWindowTokens: number | null
  runs: number
  confirmed: number
  costUsd: number | null
  turnsUsed: number
  durableTranscriptTurns: number
  kvCacheHitRatePct: number | null
  kvCacheSource: 'llm.spend' | 'scorecard' | null
  compactionFolds: number
  overflowErrors: number
  wallSec: number | null
  eligible: boolean
  error?: 'missing_db'
}

/** `128K` -> 128000, `200000` -> 200000; anything else -> null (label stays as-is in the table). */
export function armWindowTokens(label: string): number | null {
  const upper = label.trim().toUpperCase()
  const kilo = upper.endsWith('K')
  const n = Number(kilo ? upper.slice(0, -1) : upper)
  return Number.isFinite(n) && n > 0 ? Math.round(kilo ? n * 1000 : n) : null
}

const round = (n: number, places: number): number => Math.round(n * 10 ** places) / 10 ** places
const finite = (v: unknown): number | null => {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() ? Number(v) : NaN
  return Number.isFinite(n) ? n : null
}

function readScorecard(dir: string): JsonRecord {
  const path = join(dir, 'scorecard.json')
  if (!existsSync(path)) return {}
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as JsonRecord)
      : {}
  } catch (err) {
    throw new Error(`${TAG}: unreadable scorecard.json for arm dir (${(err as Error).name})`)
  }
}

/** Scorecard KV-cache hit rate (pct): explicit `kvCacheHitRatePct`, else a 0..1 `cacheHitRate` (top-level or `tokenTelemetry`). */
function scorecardKvPct(card: JsonRecord): number | null {
  const pct = finite(card.kvCacheHitRatePct)
  if (pct !== null) return pct
  const tele =
    card.tokenTelemetry && typeof card.tokenTelemetry === 'object'
      ? (card.tokenTelemetry as JsonRecord)
      : {}
  const rate = finite(card.cacheHitRate) ?? finite(tele.cacheHitRate)
  return rate === null ? null : rate * 100
}

/** Secret-free aggregates for one arm dir (numeric columns / event counts only; never bodies, prompts, or messages). */
async function summarizeArmDir(arm: string, dir: string): Promise<LiveArmRow> {
  const card = readScorecard(dir)
  const dbPath = [join(dir, 'data', 'kovo.sqlite'), join(dir, 'kovo.sqlite')].find(p =>
    existsSync(p),
  )
  const base = { arm, contextWindowTokens: armWindowTokens(arm) }
  if (!dbPath) {
    return {
      ...base,
      runs: 0,
      confirmed: 0,
      costUsd: null,
      turnsUsed: 0,
      durableTranscriptTurns: 0,
      kvCacheHitRatePct: null,
      kvCacheSource: null,
      compactionFolds: 0,
      overflowErrors: 0,
      wallSec: null,
      eligible: false,
      error: 'missing_db',
    }
  }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(dbPath, { readOnly: true })
  const one = (sql: string): JsonRecord => (db.prepare(sql).get() ?? {}) as JsonRecord
  const countKind = (kind: string): number =>
    Number(
      (
        db.prepare('SELECT COUNT(*) AS n FROM events WHERE kind = ?').get(kind) as
          | JsonRecord
          | undefined
      )?.n ?? 0,
    )
  try {
    const runs = one(
      'SELECT COUNT(*) AS n, SUM(spent_usd) AS usd, SUM(turns_used) AS turns FROM runs',
    )
    const confirmed = Number(
      one(
        `SELECT COUNT(*) AS n FROM findings WHERE json_extract(finding, '$.status') = 'confirmed'`,
      ).n ?? 0,
    )
    const spend = one(
      `SELECT COUNT(*) AS n, SUM(json_extract(detail, '$.inputTokens')) AS input,
              SUM(json_extract(detail, '$.cachedInputTokens')) AS cached,
              SUM(json_extract(detail, '$.costUsd')) AS usd
         FROM events WHERE kind = 'llm.spend' AND json_valid(detail)`,
    )
    const spendInput = finite(spend.input)
    const spendPct =
      spendInput && spendInput > 0 ? ((finite(spend.cached) ?? 0) / spendInput) * 100 : null
    const cardPct = scorecardKvPct(card)
    const kvCacheHitRatePct = spendPct ?? cardPct
    const runCount = Number(runs.n ?? 0)
    const costUsd =
      (runCount > 0 ? finite(runs.usd) : null) ?? finite(spend.usd) ?? finite(card.costUsd)
    const span = one('SELECT MIN(created_at) AS lo, MAX(created_at) AS hi FROM events')
    const lo = finite(span.lo)
    const hi = finite(span.hi)
    const cardMs = finite(card.durationMs)
    const wallSec =
      finite(card.wallSec) ??
      (cardMs !== null ? cardMs / 1000 : lo !== null && hi !== null ? (hi - lo) / 1000 : null)
    const overflowErrors = countKind('swarm.compactor.overflow_recovered')
    const pct = kvCacheHitRatePct === null ? null : round(kvCacheHitRatePct, 2)
    return {
      ...base,
      runs: runCount,
      confirmed,
      costUsd: costUsd === null ? null : round(costUsd, 6),
      turnsUsed: Number(runs.turns ?? 0),
      durableTranscriptTurns: countKind('swarm.durable_transcript.turns_written'),
      kvCacheHitRatePct: pct,
      kvCacheSource: spendPct !== null ? 'llm.spend' : cardPct !== null ? 'scorecard' : null,
      compactionFolds: countKind('swarm.compactor.folded'),
      overflowErrors,
      wallSec: wallSec === null ? null : round(wallSec, 1),
      eligible:
        pct !== null &&
        pct >= LIVE_AB_GATE.minKvCacheHitRatePct &&
        overflowErrors <= LIVE_AB_GATE.maxOverflowErrors,
    }
  } finally {
    db.close()
  }
}

/** Winner: among gate-eligible arms, most confirmed, then lowest cost (unknown cost ranks last), then label order. */
export function pickLiveWinner(rows: readonly LiveArmRow[]): {
  arm: string | null
  reason: string
} {
  const eligible = rows.filter(r => r.eligible)
  if (!eligible.length) {
    return {
      arm: null,
      reason: `no arm met >= ${LIVE_AB_GATE.minKvCacheHitRatePct}% KV-cache hit rate with ${LIVE_AB_GATE.maxOverflowErrors} overflows`,
    }
  }
  const cost = (r: LiveArmRow): number => r.costUsd ?? Number.POSITIVE_INFINITY
  const best = [...eligible].sort((a, b) => b.confirmed - a.confirmed || cost(a) - cost(b))[0]!
  return {
    arm: best.arm,
    reason: `${eligible.length}/${rows.length} arms passed the gate; highest confirmed (${best.confirmed}), lowest cost tie-break`,
  }
}

/** Paired warm-farm live A/B: one secret-free comparison table across `{ arm, dir }` pairs. */
export async function runLiveDirsStage(
  pairs: ReadonlyArray<{ arm: string; dir: string }>,
): Promise<JsonRecord> {
  const arms: LiveArmRow[] = []
  for (const { arm, dir } of pairs) arms.push(await summarizeArmDir(arm, dir))
  return {
    stage: 'live',
    mode: 'paired-dirs',
    gate: { ...LIVE_AB_GATE },
    windowControl: {
      profileField: 'contextWindow',
      compactTriggerEnv: 'KOVO_WORKING_SET_COMPACT_TOKENS',
    },
    arms,
    winner: pickLiveWinner(arms),
  }
}

/** `128K=a,200K=b` -> pairs; fails fast on a malformed or duplicate entry. */
export function parseDirsArg(raw: string): Array<{ arm: string; dir: string }> {
  const pairs = raw
    .split(',')
    .filter(Boolean)
    .map(entry => {
      const at = entry.indexOf('=')
      const arm = at > 0 ? entry.slice(0, at).trim() : ''
      const dir = at > 0 ? entry.slice(at + 1).trim() : ''
      if (!arm || !dir)
        throw new Error(`${TAG}: --dirs entries must be <arm>=<dir> (got an entry without '=')`)
      return { arm, dir: resolve(dir) }
    })
  if (new Set(pairs.map(p => p.arm)).size !== pairs.length)
    throw new Error(`${TAG}: --dirs has a duplicate arm label`)
  return pairs
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const str = { type: 'string' } as const
  const { values: v } = parseArgs({
    args: [...argv],
    options: {
      stage: str,
      turns: str,
      seed: str,
      cassettes: str,
      arms: str,
      target: str,
      seeds: str,
      db: str,
      'run-ids': str,
      dirs: str,
    },
  })
  const list = (x: string | undefined): string[] | undefined => x?.split(',').filter(Boolean)
  const stage = v.stage ?? 'wire'
  let out: JsonRecord
  if (stage === 'wire') {
    out = await runWireStage({
      ...(v.turns ? { turns: Number(v.turns) } : {}),
      ...(v.seed ? { seed: Number(v.seed) } : {}),
      ...(v.cassettes ? { cassettes: resolve(v.cassettes) } : {}),
      ...(v.arms ? { arms: list(v.arms)! } : {}),
    })
  } else if (stage === 'live' && v.dirs) {
    out = await runLiveDirsStage(parseDirsArg(v.dirs))
  } else if (stage === 'live' && v.target) {
    const dataDir = process.env.KOVO_DATA_DIR
    const db = v.db ?? (dataDir ? join(dataDir, 'kovo.sqlite') : undefined)
    out = await runLiveStage({
      target: v.target,
      arms: (list(v.arms) ?? ['128000', '200000', '400000']).map(Number),
      seeds: (list(v.seeds) ?? ['1']).map(Number),
      ...(db ? { db: resolve(db) } : {}),
      ...(v['run-ids'] ? { runIds: list(v['run-ids'])! } : {}),
    })
  } else {
    console.error(
      `${TAG}: --stage wire | --stage live --target <app> | --stage live --dirs 128K=<dir>,200K=<dir>`,
    )
    return 2
  }
  console.log(JSON.stringify(out, null, 2))
  return 0
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().then(code => (process.exitCode = code))
}
