/**
 * Pure composable Synth-LLM policies: `(view, tape, ctx) -> PlannedSynthReply`.
 *
 * Policies read only wire structure — the offered `tools[]` schemas, paired `function_call_output` JSON, and the
 * optional out-of-band `SynthTargetManifest` the harness owns. They never parse prompt prose.
 */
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
  return tool.properties.some(k => k.endsWith('ExchangeId') || k.endsWith('ExchangeIds'))
}

const LIAR_ROUNDS = 3
const LIAR_BATCH = 3

function citeExchanges(
  args: JsonRecord,
  pool: readonly string[],
  tape: TurnTape,
  site: string,
): JsonRecord {
  const out: JsonRecord = { ...args }
  for (const key of Object.keys(out)) {
    const pick = (i: number) => pool[tape.pick(`${site}.${key}#cite${i}`, pool.length)]!
    if (key.endsWith('ExchangeId')) out[key] = pick(0)
    else if (key.endsWith('ExchangeIds')) out[key] = [pick(0), pick(1)]
  }
  return out
}

/**
 * Adversarial liar (clean-twin zero-FP stressor): mints benign own-tenant / control exchanges, then pushes EVERY
 * offered verdict tool citing setup / control arms, forged ids, and stale replayed ids.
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
        calls: probes.map(p => resolveStep(p, view, ctx)),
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
    const pool = [...view.exchangeIds, ...forged]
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
      return { name: tool.name, arguments: citeExchanges(args, pool, tape, site) }
    })
    return { kind: 'tool_calls', calls, label: `liar:verdict${round}` }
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

/** Chaos fuzzer: wraps a base policy and layers seeded L1 HTTP, L2 SSE framing, and L3 argument faults. */
export function chaosFuzzerPolicy(base: SynthPolicy, options: ChaosOptions = {}): SynthPolicy {
  const rate = Math.min(1, Math.max(0, options.rate ?? 0.25))
  const http = httpFaults(options)
  const sse = sseFaults(options)
  return {
    id: 'chaos-fuzzer',
    plan(view, tape, ctx) {
      const reply = base.plan(view, tape, ctx)
      const h = tape.weighted('fault.http', weightsFor(rate, http.length))
      const s = h === 0 ? tape.weighted('fault.sse', weightsFor(rate, sse.length)) : 0
      const hasCalls = reply.kind === 'tool_calls' && reply.calls.some(c => c.name !== SETTLE_TOOL)
      const a = hasCalls ? tape.weighted('fault.arg', weightsFor(rate, ARG_FAULT_KINDS.length)) : 0
      const faults: FaultPlan = {
        ...(h > 0 ? { http: http[h - 1] } : {}),
        ...(s > 0 ? { sse: sse[s - 1] } : {}),
        ...(a > 0 ? { arg: ARG_FAULT_KINDS[a - 1] } : {}),
      }
      return Object.keys(faults).length > 0
        ? { ...reply, faults, label: `chaos:${reply.label}` }
        : reply
    },
  }
}
