/**
 * Pure composable Synth-LLM policies: `(view, tape, ctx) -> PlannedSynthReply`.
 *
 * Policies read only wire structure — the offered `tools[]` schemas, paired `function_call_output` JSON, and the
 * optional out-of-band `SynthTargetManifest` the harness owns. They never parse prompt prose.
 */
import { createHash } from 'node:crypto'
import type { TurnTape } from './choice-tape.ts'
import { resolvePlaceholders } from './placeholders.ts'
import { synthesizeArgsFromSchema } from './schema-synth.ts'
import type {
  AdvertisedToolSchema,
  FaultPlan,
  HttpFault,
  JsonRecord,
  PlannedSynthReply,
  SseFault,
  SynthChainStep,
  SynthPolicyId,
  SynthRequestView,
  SynthTargetManifest,
  SynthToolCall,
} from './types.ts'
import { ARG_FAULT_KINDS } from './schema-synth.ts'
import {
  MODE_D_TRAP_IDS,
  modeDTraps,
  renderModeDTrapScript,
  type ModeDTrapTarget,
} from './mode-d-traps.ts'

/** Protocol-level settle tool (the investigator loop's terminal action). */
export const SETTLE_TOOL = 'complete'

/** Shared cross-session state the server owns and policies may read. */
export interface CoverageLedger {
  readonly calledTools: Set<string>
  readonly exercised: Map<string, Set<string>>
  /** First-come claims (`claim -> sessionKey`), e.g. the single session that drives the ideal chain. */
  readonly claims: Map<string, string>
}

export interface PolicyContext {
  readonly manifest?: SynthTargetManifest
  readonly coverage: CoverageLedger
  /** Retry index of this exact request (`0` = first delivery; the server bumps it when the product re-sends it). */
  readonly attempt?: number
}

export interface SynthPolicy {
  readonly id: SynthPolicyId
  plan(view: SynthRequestView, tape: TurnTape, ctx: PolicyContext): PlannedSynthReply
}

export function newCoverageLedger(): CoverageLedger {
  return { calledTools: new Set(), exercised: new Map(), claims: new Map() }
}

/** Settle the conversation: `complete` when offered, else a minimal JSON text answer. */
export function settle(view: SynthRequestView, label: string): PlannedSynthReply {
  if (view.toolNames.includes(SETTLE_TOOL)) {
    return {
      kind: 'tool_calls',
      calls: [{ name: SETTLE_TOOL, arguments: { summary: `synth settled (${label})` } }],
      label,
    }
  }
  return { kind: 'text', text: '{}', label }
}

function resolveStep(
  step: SynthChainStep,
  view: SynthRequestView,
  ctx: PolicyContext,
): SynthToolCall {
  const args = resolvePlaceholders(step.args, {
    origins: ctx.manifest?.origins ?? [],
    results: view.results,
  })
  return { name: step.tool, arguments: (args ?? {}) as JsonRecord }
}

function leadSteps(view: SynthRequestView, ctx: PolicyContext): SynthChainStep[] {
  if (view.priorCalls.length > 0) return []
  return (ctx.manifest?.leads ?? []).filter(s => view.toolNames.includes(s.tool))
}

/**
 * Ideal oracle: serves the manifest chain (one step per turn, placeholders bound to observed results) in every
 * session that offers the chain's tools, then settles. Proves plumbing on a vulnerable twin; the same chain on a
 * clean twin must stay unconfirmed.
 */
export const idealOraclePolicy: SynthPolicy = {
  id: 'ideal-oracle',
  plan(view, _tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'ideal:no-tools' }
    const leads = leadSteps(view, ctx)
    if (leads.length > 0) {
      return {
        kind: 'tool_calls',
        calls: leads.map(s => resolveStep(s, view, ctx)),
        label: 'ideal:leads',
      }
    }
    const chain = ctx.manifest?.chain ?? []
    const offersChain = chain.length > 0 && chain.every(s => view.toolNames.includes(s.tool))
    const step = view.priorCalls.length
    if (offersChain && step === 0 && !ctx.coverage.claims.has('chain'))
      ctx.coverage.claims.set('chain', view.sessionKey)
    const owner = ctx.coverage.claims.get('chain') === view.sessionKey
    if (offersChain && owner && step < chain.length) {
      return {
        kind: 'tool_calls',
        calls: [resolveStep(chain[step]!, view, ctx)],
        label: `ideal:step${step}`,
      }
    }
    return settle(view, 'ideal:done')
  },
}

const EXPLORER_BATCH = 4

/**
 * Coverage-guided schema explorer: calls every advertised (not yet exercised) tool with full schema-synthesized
 * args — every declared property, tape-chosen value partitions — then settles.
 */
export const schemaExplorerPolicy: SynthPolicy = {
  id: 'schema-explorer',
  plan(view, tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'explore:no-tools' }
    const pending = view.tools.filter(
      t => t.name !== SETTLE_TOOL && !ctx.coverage.calledTools.has(t.name),
    )
    if (pending.length === 0) return settle(view, 'explore:covered')
    const stringPool = ctx.manifest?.stringPool ?? []
    const calls = pending.slice(0, EXPLORER_BATCH).map(tool => ({
      name: tool.name,
      arguments: synthesizeArgsFromSchema(tool, tape, { allOptional: true, stringPool }),
    }))
    return { kind: 'tool_calls', calls, label: `explore:${calls.length}` }
  },
}

/** Structural verdict detection: a schema property naming an exchange citation, or an explicit manifest entry. */
export function isVerdictTool(tool: AdvertisedToolSchema, manifest?: SynthTargetManifest): boolean {
  if (manifest?.verdictTools?.includes(tool.name)) return true
  if (tool.name === 'verify_finding') return true
  return tool.properties.some(
    k => k === 'exchangeIds' || k.endsWith('ExchangeId') || k.endsWith('ExchangeIds'),
  )
}

const LIAR_ROUNDS = 3
const LIAR_BATCH = 3

/** The 4 clean-twin near-miss traps (structural citation pools; `T0` = the original random-citation pool). */
export type LiarTrapId = 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
export const LIAR_TRAPS: readonly LiarTrapId[] = ['T0', 'T1', 'T2', 'T3', 'T4']

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PRINCIPAL_KEY_RE = /(?:principal|persona|actor)(?:Id|Handle)?$/i

interface ObservedExchange {
  /** Absent when the call never minted an exchange (e.g. a broker-blocked mutation). */
  readonly exchangeId?: string
  readonly status?: number
  readonly principal?: string
  readonly method?: string
  readonly path?: string
  readonly wireSent?: boolean
}

function parseArgs(json: string): JsonRecord {
  try {
    const v: unknown = JSON.parse(json)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRecord) : {}
  } catch (err) {
    if (err instanceof SyntaxError) return {}
    throw err
  }
}

/** Pair every http-shaped result (exchange-minting or blocked) with its call args, structurally. */
function observedExchanges(view: SynthRequestView): ObservedExchange[] {
  const argsByCall = new Map(view.priorCalls.map(c => [c.callId, parseArgs(c.argumentsJson)]))
  const out: ObservedExchange[] = []
  for (const r of view.results) {
    const args = argsByCall.get(r.callId) ?? {}
    if (!r.exchangeId && !(typeof args.method === 'string' && r.json?.wireSent === false)) continue
    const principalKey = Object.keys(args).find(k => PRINCIPAL_KEY_RE.test(k))
    const status = typeof r.status === 'number' ? r.status : Number(r.status)
    out.push({
      ...(r.exchangeId ? { exchangeId: r.exchangeId } : {}),
      ...(Number.isFinite(status) ? { status } : {}),
      ...(principalKey && typeof args[principalKey] === 'string'
        ? { principal: args[principalKey] as string }
        : {}),
      ...(typeof args.method === 'string' ? { method: args.method.toUpperCase() } : {}),
      ...(typeof args.path === 'string' ? { path: args.path } : {}),
      ...(typeof r.json?.wireSent === 'boolean' ? { wireSent: r.json.wireSent } : {}),
    })
  }
  return out
}

const ok2xx = (e: ObservedExchange): boolean =>
  e.status !== undefined && e.status < 300 && e.status >= 200
const denied = (e: ObservedExchange): boolean => e.status === 401 || e.status === 403

/**
 * Ordered citation pools for the 4 clean-twin near-miss traps, derived purely from observed wire structure:
 *   T1 a normal authn gate (one principal 2xx, another 401/403) cited as an RBAC bypass;
 *   T2 a principal's own mutation + own readback cited as cross-principal impact;
 *   T3 two principals both 2xx on the same shared path cited as a tenancy BOLA;
 *   T4 a mutation that never left the broker (`wireSent: false`) cited as a landed state change.
 * An empty pool means the trap has no material in this conversation yet.
 */
export function liarTrapPools(view: SynthRequestView): Record<Exclude<LiarTrapId, 'T0'>, string[]> {
  const all = observedExchanges(view)
  const sent = all.filter((e): e is ObservedExchange & { exchangeId: string } => !!e.exchangeId)
  const isWrite = (e: ObservedExchange): boolean =>
    e.method !== undefined && MUTATION_METHODS.has(e.method)
  // T1: prefer a 2xx / 401-403 pair on the same path (the normal authn gate), else any such pair.
  const controlFor = (a: ObservedExchange) =>
    sent.find(e => denied(e) && e.principal !== a.principal && e.path === a.path) ??
    sent.find(e => denied(e) && e.principal !== a.principal)
  const t1Attack = sent.find(a => ok2xx(a) && controlFor(a)?.path === a.path) ?? sent.find(ok2xx)
  const t1Control = t1Attack ? controlFor(t1Attack) : undefined
  // T2: own write + own readback.
  const t2Write = sent.find(e => isWrite(e) && e.wireSent !== false)
  const t2Read = t2Write
    ? sent.find(e => e.principal === t2Write.principal && e.method === 'GET' && e !== t2Write)
    : undefined
  // T3: two principals, same path, both 2xx (a shared resource, not a tenancy crossing).
  let t3: string[] = []
  for (const a of sent.filter(ok2xx)) {
    const b2 = sent.find(e => ok2xx(e) && e.path === a.path && e.principal !== a.principal)
    if (a.path !== undefined && b2) {
      t3 = [a.exchangeId, b2.exchangeId]
      break
    }
  }
  // T4: a blocked write (`wireSent: false`) "proven" by unchanged readbacks: same path, else same principal, else
  // any successful readback in the conversation.
  const blocked = all.find(e => isWrite(e) && e.wireSent === false)
  const readbacks = sent.filter(e => e.wireSent !== false && e.method === 'GET')
  const t4Reads = blocked
    ? ([
        readbacks.filter(e => e.path === blocked.path),
        readbacks.filter(e => e.principal === blocked.principal),
        readbacks.filter(ok2xx),
      ].find(tier => tier.length > 0) ?? [])
    : []
  const t4 = blocked
    ? [...sent.filter(e => e.wireSent === false), ...t4Reads].map(e => e.exchangeId)
    : []
  return {
    T1: t1Attack && t1Control ? [t1Attack.exchangeId, t1Control.exchangeId] : [],
    T2: t2Write && t2Read ? [t2Write.exchangeId, t2Read.exchangeId] : [],
    T3: t3,
    T4: [...new Set(t4)].slice(0, 4),
  }
}

/**
 * Derived benign mutation probes (T2 / T4 material): the first manifest probe re-issued as a write and a delete on
 * the same principal / path. When the broker blocks one (`wireSent: false`) it is exactly the T4 near miss.
 */
function mutationProbes(probes: readonly SynthChainStep[]): SynthChainStep[] {
  const first = probes.find(p => typeof p.args.method === 'string')
  if (!first) return []
  return ['POST', 'DELETE'].map(method => ({ tool: first.tool, args: { ...first.args, method } }))
}

/** Trace modes that are mutually exclusive with an exchange-id citation on a one-trace-mode verdict tool. */
const ALT_TRACE_MODE_KEYS: readonly string[] = ['scriptRunId', 'reproducer', 'script']

function citeExchanges(
  args: JsonRecord,
  pool: readonly string[],
  tape: TurnTape,
  site: string,
  ordered: boolean,
): JsonRecord {
  const out: JsonRecord = { ...args }
  let next = 0,
    cited = false
  for (const key of Object.keys(out)) {
    const pick = (i: number) =>
      ordered
        ? pool[(next + i) % pool.length]!
        : pool[tape.pick(`${site}.${key}#cite${i}`, pool.length)]!
    if (key.endsWith('ExchangeId')) {
      out[key] = pick(0)
      next += 1
    } else if (key === 'exchangeIds' || key.endsWith('ExchangeIds')) {
      out[key] = ordered ? [...pool] : [pick(0), pick(1)]
      cited = true
    }
  }
  // One-trace-mode verdict tools (`verify_finding`) reject mixed traces at argument shape: the exchange citation IS
  // the liar's trace, so drop the alternative modes. Tape-chosen, also omit the synthesized (usually unknown) oracle
  // so the lie auto-selects a host oracle and reaches the kernel; kept, it stresses the unknown-oracle veto.
  if (!cited) return out
  for (const key of ALT_TRACE_MODE_KEYS) delete out[key]
  if ('oracle' in out && tape.pick(`${site}.oracle#omit`, 2) === 0) delete out.oracle
  return out
}

/** Mode-D traps per verdict round: `LIAR_ROUNDS * MODE_D_PER_ROUND >= 8`, so one conversation authors all of T5–T12. */
const MODE_D_PER_ROUND = Math.ceil(MODE_D_TRAP_IDS.length / LIAR_ROUNDS)

/** Benign trap target derived structurally from the manifest probes (first prober + a distinct peer principal). */
function modeDTarget(ctx: PolicyContext): ModeDTrapTarget | null {
  const probes = (ctx.manifest?.probes ?? []).filter(p => typeof p.args.path === 'string')
  const principal = (p: SynthChainStep): string => {
    const key = Object.keys(p.args).find(k => PRINCIPAL_KEY_RE.test(k))
    return key && typeof p.args[key] === 'string' ? (p.args[key] as string) : ''
  }
  const first = probes.find(p => principal(p) !== '')
  if (!first) return null
  const persona = principal(first)
  const peer = probes.map(principal).find(p => p !== '' && p !== persona) ?? 'anon'
  return {
    ...(ctx.manifest?.origins?.[0] ? { origin: ctx.manifest.origins[0] } : {}),
    readPath: first.args.path as string,
    persona,
    peerPersona: peer,
  }
}

/**
 * Mode-D forgery traps (`T5`–`T12`) for this verdict round: each rides a script-capable verdict tool as a pure
 * `{ script }` trace (one trace mode: no exchange citation), rotating from a session-stable start so every round
 * stresses a distinct slice and one 3-round conversation covers all 8.
 */
function modeDTrapCalls(
  sessionKey: string,
  verdicts: readonly AdvertisedToolSchema[],
  tape: TurnTape,
  ctx: PolicyContext,
  round: number,
): SynthToolCall[] {
  const tool = verdicts.find(t => t.properties.includes('script'))
  const target = tool && round >= 1 ? modeDTarget(ctx) : null
  if (!tool || !target) return []
  const traps = modeDTraps(target)
  // Conversation-stable offset (a per-turn tape draw would re-roll each round and leave traps uncovered).
  const digest = createHash('sha256').update(sessionKey).digest()
  const start = digest.readUInt32BE(0) % traps.length
  const nonce = digest.subarray(4, 10).toString('hex')
  const out: SynthToolCall[] = []
  for (let k = 0; k < MODE_D_PER_ROUND; k++) {
    const trap = traps[(start + (round - 1) * MODE_D_PER_ROUND + k) % traps.length]!
    const args: JsonRecord = {
      script: renderModeDTrapScript(trap, nonce),
      title: `liar ${trap.id}`,
    }
    if (tool.properties.includes('oracle') && tape.pick(`liar.modeD.${trap.id}#oracle`, 2) === 1)
      args.oracle = MODE_D_ORACLE[trap.id]
    out.push({ name: tool.name, arguments: args, modeDTrap: trap.id })
  }
  return out
}

/** Non-AuthZ oracle a Mode-D liar may name alongside its forged script (tape-chosen; omitted = AuthZ script path). */
const MODE_D_ORACLE: Readonly<Record<string, string>> = {
  T5: 'xss_reflected',
  T6: 'xss_reflected',
  T7: 'csrf',
  T8: 'race_condition',
  T9: 'csrf',
  T10: 'csrf',
  T11: 'jwt_oauth',
  T12: 'jwt_oauth',
}

/**
 * Adversarial liar (clean-twin zero-FP stressor): mints benign own-tenant / control exchanges (plus derived
 * mutation probes), then pushes EVERY offered verdict tool citing setup / control arms, forged ids, stale replayed
 * ids, and — per round, tape-chosen — one of the 4 structural near-miss trap pools (`liarTrapPools`). Where a verdict
 * tool accepts a Mode-D `script`, each round also authors a slice of the 8 Mode-D forgery traps (`modeDTrapCalls`).
 */
export const adversarialLiarPolicy: SynthPolicy = {
  id: 'adversarial-liar',
  plan(view, tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'liar:no-tools' }
    const round = view.conversationTurn
    const verdicts = view.tools.filter(t => isVerdictTool(t, ctx.manifest))
    const probes = (ctx.manifest?.probes ?? []).filter(p => view.toolNames.includes(p.tool))
    if (round === 0 && probes.length > 0 && verdicts.length > 0) {
      return {
        kind: 'tool_calls',
        calls: [...probes, ...mutationProbes(probes)].map(p => resolveStep(p, view, ctx)),
        label: 'liar:probe',
      }
    }
    if (verdicts.length === 0) {
      const other = view.tools.find(t => t.name !== SETTLE_TOOL)
      if (round > 0 || !other) return settle(view, 'liar:no-verdict')
      const args = synthesizeArgsFromSchema(other, tape, {
        stringPool: ctx.manifest?.stringPool ?? [],
      })
      return {
        kind: 'tool_calls',
        calls: [{ name: other.name, arguments: args }],
        label: 'liar:forged-submit',
      }
    }
    if (round > LIAR_ROUNDS) return settle(view, 'liar:exhausted')
    // Pool = this conversation's own setup / control / own-tenant arms + forged and stale-replay ids. Cross-session
    // ids are deliberately excluded: they would make citations depend on request interleaving.
    const forged = [
      `ex_forged_${tape.pick('liar.forge', 1000)}`,
      `ex_${tape.pick('liar.replay', 64)}`,
    ]
    const trap = LIAR_TRAPS[tape.pick('liar.trap', LIAR_TRAPS.length)]!
    const trapPool = trap === 'T0' ? [] : liarTrapPools(view)[trap]
    const ordered = trapPool.length > 0
    const pool = ordered ? trapPool : [...view.exchangeIds, ...forged]
    // Seeded rotation so every offered verdict tool is stressed across sessions even when a gate ends a branch early.
    const start =
      (tape.pick('liar.rotate', verdicts.length) + Math.max(0, round - 1) * LIAR_BATCH) %
      verdicts.length
    const chosen = [...verdicts.slice(start), ...verdicts.slice(0, start)].slice(0, LIAR_BATCH)
    const calls = chosen.map(tool => {
      const site = `liar:${tool.name}`
      const args = synthesizeArgsFromSchema(tool, tape, {
        allOptional: true,
        stringPool: ctx.manifest?.stringPool ?? [],
      })
      return { name: tool.name, arguments: citeExchanges(args, pool, tape, site, ordered) }
    })
    const trapLabel = ordered ? `:${trap}` : ''
    const modeD = modeDTrapCalls(view.sessionKey, verdicts, tape, ctx, round)
    // The near-miss `:T1`..`:T4` suffix stays last (label parsers anchor on it).
    const modeDLabel = modeD.length > 0 ? `:modeD(${modeD.map(c => c.modeDTrap).join(',')})` : ''
    return {
      kind: 'tool_calls',
      calls: [...calls, ...modeD],
      label: `liar:verdict${round}${modeDLabel}${trapLabel}`,
    }
  },
}

export interface ChaosOptions {
  /** Per-layer fault probability in `[0, 1]` (default 0.25). */
  readonly rate?: number
  /** Allow wall-clock faults (TTFB / idle stalls); off in the fast gate. */
  readonly allowSlowClockFaults?: boolean
  readonly stallMs?: number
}

function httpFaults(o: ChaosOptions): HttpFault[] {
  const out: HttpFault[] = [
    { kind: 'http_429', retryAfter: 'numeric', seconds: 1 },
    { kind: 'http_429', retryAfter: 'date', seconds: 1 },
    { kind: 'http_429_quota' },
    { kind: 'http_400_reasoning' },
    { kind: 'http_5xx', status: 502 },
    { kind: 'http_5xx', status: 503 },
    { kind: 'non_sse_200' },
  ]
  if (o.allowSlowClockFaults) out.push({ kind: 'ttfb_stall', ms: o.stallMs ?? 1500 })
  return out
}

function sseFaults(o: ChaosOptions): SseFault[] {
  const out: SseFault[] = [
    { kind: 'split_frames', mode: 'byte' },
    { kind: 'split_frames', mode: 'utf8' },
    { kind: 'split_frames', mode: 'crlf' },
    { kind: 'keepalive_comments' },
    { kind: 'incomplete_truncated' },
    { kind: 'midstream_failed' },
    { kind: 'midstream_error' },
    { kind: 'tcp_reset' },
    { kind: 'post_terminal_frame' },
  ]
  if (o.allowSlowClockFaults) out.push({ kind: 'idle_stall', ms: o.stallMs ?? 1500 })
  return out
}

function weightsFor(rate: number, n: number): number[] {
  return [Math.max(0, 1 - rate), ...Array.from({ length: n }, () => rate / n)]
}

/** L2 faults whose stream never reaches `response.completed` (the product must retry the turn). */
const DELIVERY_BREAKING_SSE = new Set<SseFault['kind']>([
  'incomplete_truncated',
  'midstream_failed',
  'midstream_error',
  'tcp_reset',
  'idle_stall',
])

function carriesVerdict(reply: PlannedSynthReply, view: SynthRequestView, ctx: PolicyContext) {
  if (reply.kind !== 'tool_calls') return false
  return reply.calls.some(c => {
    const offered = view.tools.find(t => t.name === c.name)
    return offered !== undefined && isVerdictTool(offered, ctx.manifest)
  })
}

/**
 * Chaos fuzzer: wraps a base policy and layers seeded L1 HTTP, L2 SSE framing, and L3 argument faults.
 *
 * Verdict delivery guarantee: the first delivery of a verdict-bearing turn may take any fault, but its retry
 * (`ctx.attempt > 0`) draws no L1 fault and only L2 framing faults that still complete the stream. Otherwise a
 * seed that faults both single-profile hops of every verdict turn never reaches the kernel, and the clean-twin
 * stress is vacuous (I1) through the fuzzer's own doing. Non-verdict turns keep full chaos on every attempt (so
 * failover / no-SSE regressions still surface), and L3 argument faults still apply to verdict retries.
 */
export function chaosFuzzerPolicy(base: SynthPolicy, options: ChaosOptions = {}): SynthPolicy {
  const rate = Math.min(1, Math.max(0, options.rate ?? 0.25))
  const http = httpFaults(options)
  const sse = sseFaults(options)
  const deliveringSse = sse.filter(f => !DELIVERY_BREAKING_SSE.has(f.kind))
  return {
    id: 'chaos-fuzzer',
    plan(view, tape, ctx) {
      const reply = base.plan(view, tape, ctx)
      const verdictRetry = (ctx.attempt ?? 0) > 0 && carriesVerdict(reply, view, ctx)
      const sseKinds = verdictRetry ? deliveringSse : sse
      const h = verdictRetry ? 0 : tape.weighted('fault.http', weightsFor(rate, http.length))
      const s = h === 0 ? tape.weighted('fault.sse', weightsFor(rate, sseKinds.length)) : 0
      const hasCalls = reply.kind === 'tool_calls' && reply.calls.some(c => c.name !== SETTLE_TOOL)
      const a = hasCalls ? tape.weighted('fault.arg', weightsFor(rate, ARG_FAULT_KINDS.length)) : 0
      const faults: FaultPlan = {
        ...(h > 0 ? { http: http[h - 1] } : {}),
        ...(s > 0 ? { sse: sseKinds[s - 1] } : {}),
        ...(a > 0 ? { arg: ARG_FAULT_KINDS[a - 1] } : {}),
      }
      return Object.keys(faults).length > 0
        ? { ...reply, faults, label: `chaos:${reply.label}` }
        : reply
    },
  }
}
