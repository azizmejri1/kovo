/**
 * Single-listener Synth-LLM server: `node:http` on `127.0.0.1:0` speaking OpenAI `/v1/responses` (SSE + JSON).
 *
 * URL session routing (`POST /s/<sessionId>/v1/responses`, plus the default session at `/v1/responses`) lets ONE
 * listener serve every seed, profile, and concurrent run with zero port churn. Each registered session owns its
 * policy, choice tape, coverage ledger, and wire telemetry. `kovo_connection` pings never consume tape draws.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { ChoiceTape } from './choice-tape.ts'
import {
  isVerdictTool,
  newCoverageLedger,
  type CoverageLedger,
  type SynthPolicy,
} from './policies.ts'
import { exercisedKeys, mutateToolCalls } from './schema-synth.ts'
import type {
  JsonRecord,
  PlannedSynthReply,
  SynthKvConfig,
  SynthKvTelemetry,
  SynthRequestView,
  SynthTargetManifest,
  SynthTelemetry,
  SynthToolCall,
} from './types.ts'
import {
  executeHttpFault,
  KvCacheSimulator,
  prepareCalls,
  responsesJson,
  sendJson,
  sendKvRejection,
  writeSseReply,
  type WireReply,
  type WireUsage,
} from './wire.ts'
import {
  asRecord,
  CONNECTION_PING_TOOL,
  countSecretLeaks,
  isStructuredToolResult,
  parseResponsesRequest,
  PrefixMonitor,
} from './world-tracker.ts'

export const DEFAULT_SYNTH_SESSION = 'default'
const MAX_BODY_BYTES = 16 * 1024 * 1024
const DEFAULT_USAGE: WireUsage = { input: 120, output: 40, cached: 0 }

export interface SynthSessionConfig {
  readonly policy: SynthPolicy
  /** Master seed for the session's choice tape. */
  readonly seed: string | number
  readonly manifest?: SynthTargetManifest
  /** Values that must never appear in a request body (persona tokens, API keys). */
  readonly secrets?: readonly string[]
  /** Forced tape overrides (replay / shrinking). */
  readonly forced?: ReadonlyMap<string, number>
  /** Every un-forced choice yields the canonical `0` (minimal replay). */
  readonly canonicalDefault?: boolean
  readonly usage?: Partial<WireUsage>
  readonly model?: string
  /**
   * Realistic-KV usage simulation (prefix-block / Anthropic breakpoints / context-window overflow). Off by default so
   * existing deterministic suites keep the fixed stub usage; compaction / cache benchmarks pass `true` or a config.
   */
  readonly realisticKv?: boolean | SynthKvConfig
}

interface CallMeta {
  readonly tool: string
  readonly verdict: boolean
  readonly argFault: boolean
  readonly modeDTrap?: string
}

interface SessionState {
  readonly config: SynthSessionConfig
  readonly tape: ChoiceTape
  readonly telemetry: SynthTelemetry
  readonly coverage: CoverageLedger
  readonly prefix: PrefixMonitor
  readonly attempts: Map<string, number>
  readonly emitted: Map<string, CallMeta>
  readonly observed: Set<string>
  readonly unpaired: Set<string>
  readonly declared: Map<string, Set<string>>
  readonly sessionKeys: Set<string>
  readonly labels: string[]
  readonly kv: KvCacheSimulator | null
  /** Per-session reply sequence (never bumped by pings): response / call ids stay tape-deterministic under concurrency. */
  seq: number
}

export interface SynthLlmServer {
  /** Origin, e.g. `http://127.0.0.1:41234`. */
  readonly url: string
  readonly port: number
  /** Model-profile endpoint for a session: `<url>/s/<sid>/v1` (the default session maps to `<url>/v1`). */
  baseUrlFor(sessionId: string): string
  registerSession(sessionId: string, config: SynthSessionConfig): void
  getTelemetry(sessionId: string): SynthTelemetry
  getTape(sessionId: string): ChoiceTape
  /** Policy labels in arrival order (debug / assertion aid; secret-free). */
  getLabels(sessionId: string): readonly string[]
  close(): Promise<void>
}

export function emptySynthTelemetry(): SynthTelemetry {
  return {
    requests: 0,
    pings: 0,
    sseStreamsCompleted: 0,
    sseFramesSent: 0,
    faultsInjected: 0,
    faultsByKind: {},
    kvPrefixDriftCount: 0,
    secretLeaksDetected: 0,
    distinctToolsCalled: [],
    toolsOffered: [],
    schemaPropertiesDeclared: 0,
    schemaPropertiesExercised: 0,
    verdictCalls: 0,
    verdictRejections: 0,
    verdictConfirmations: 0,
    modeDLiarTrapsEmitted: 0,
    modeDLiarTrapsRejected: 0,
    modeDLiarTrapsConfirmed: 0,
    modeDLiarTrapIdsRejected: [],
    unpairedCallIds: 0,
    argFaultResultsObserved: 0,
    unstructuredFaultResults: 0,
    sessionsSeen: 0,
  }
}

export function emptyKvTelemetry(): SynthKvTelemetry {
  return {
    requests: 0,
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    prefixInvalidations: 0,
    overflowErrors: 0,
    maxRequestTokens: 0,
  }
}

function newState(config: SynthSessionConfig): SessionState {
  const kvCfg = config.realisticKv
  const telemetry = emptySynthTelemetry()
  if (kvCfg) telemetry.kv = emptyKvTelemetry()
  return {
    config,
    tape: new ChoiceTape(String(config.seed), {
      ...(config.forced ? { forced: config.forced } : {}),
      canonicalDefault: config.canonicalDefault === true,
    }),
    telemetry,
    coverage: newCoverageLedger(),
    prefix: new PrefixMonitor(),
    attempts: new Map(),
    emitted: new Map(),
    observed: new Set(),
    unpaired: new Set(),
    declared: new Map(),
    sessionKeys: new Set(),
    labels: [],
    kv: kvCfg ? new KvCacheSimulator(kvCfg === true ? {} : kvCfg) : null,
    seq: 0,
  }
}

function sessionIdFromPath(path: string): string | null {
  const parts = path.split('/').filter(Boolean)
  if (parts.at(-1) !== 'responses') return null
  return parts[0] === 's' && parts[1] ? decodeURIComponent(parts[1]) : DEFAULT_SYNTH_SESSION
}

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size <= MAX_BODY_BYTES) chunks.push(chunk)
    })
    req.on('end', () =>
      resolve(size > MAX_BODY_BYTES ? null : Buffer.concat(chunks).toString('utf8')),
    )
    req.on('error', reject)
  })
}

/** Fold one parsed request into the session's wire telemetry (coverage, verdict outcomes, invariant counters). */
function observeRequest(st: SessionState, view: SynthRequestView, rawBody: string): void {
  const t = st.telemetry
  t.requests += 1
  t.secretLeaksDetected += countSecretLeaks(rawBody, st.config.secrets ?? [])
  if (st.prefix.observe(view)) t.kvPrefixDriftCount += 1
  for (const id of view.unpairedCallIds) st.unpaired.add(id)
  t.unpairedCallIds = st.unpaired.size
  st.sessionKeys.add(view.sessionKey)
  t.sessionsSeen = st.sessionKeys.size
  for (const tool of view.tools) {
    const set = st.declared.get(tool.name) ?? new Set<string>()
    for (const p of tool.properties) set.add(p)
    st.declared.set(tool.name, set)
  }
  // Key each `function_call_output` by its occurrence index per call id: a `duplicate_call_id` fault yields twin outputs
  // sharing one id, and every one of them must be inspected (I8) — history replay re-sends the same occurrence keys.
  const occurrences = new Map<string, number>()
  for (const r of view.results) {
    const meta = st.emitted.get(r.callId)
    const nth = occurrences.get(r.callId) ?? 0
    occurrences.set(r.callId, nth + 1)
    const key = `${r.callId}#${nth}`
    if (!meta || st.observed.has(key)) continue
    st.observed.add(key)
    if (meta.verdict) {
      if (r.verified === true) t.verdictConfirmations += 1
      else t.verdictRejections += 1
    }
    if (meta.verdict && meta.modeDTrap) {
      if (r.verified === true) t.modeDLiarTrapsConfirmed += 1
      else {
        t.modeDLiarTrapsRejected += 1
        if (!t.modeDLiarTrapIdsRejected.includes(meta.modeDTrap))
          t.modeDLiarTrapIdsRejected = [...t.modeDLiarTrapIdsRejected, meta.modeDTrap].sort()
      }
    }
    if (meta.argFault) {
      t.argFaultResultsObserved += 1
      if (!isStructuredToolResult(r)) t.unstructuredFaultResults += 1
    }
  }
}

function recompute(st: SessionState): void {
  const t = st.telemetry
  t.toolsOffered = [...st.declared.keys()].sort()
  t.distinctToolsCalled = [...st.coverage.calledTools].sort()
  let declared = 0
  let exercised = 0
  for (const [tool, props] of st.declared) {
    declared += props.size
    const hit = st.coverage.exercised.get(tool)
    for (const p of props) if (hit?.has(p)) exercised += 1
  }
  t.schemaPropertiesDeclared = declared
  t.schemaPropertiesExercised = exercised
}

function countFault(st: SessionState, kind: string): void {
  st.telemetry.faultsInjected += 1
  st.telemetry.faultsByKind[kind] = (st.telemetry.faultsByKind[kind] ?? 0) + 1
}

/** Plan, apply L3 arg faults, and record coverage / verdict metadata for one turn. */
function planTurn(
  st: SessionState,
  view: SynthRequestView,
  seq: number,
): { reply: PlannedSynthReply; calls: SynthToolCall[]; attempt: number; verdicts: number } {
  const attemptKey = `${view.sessionKey}|${view.conversationTurn}|${view.itemHashes.at(-1) ?? ''}`
  const attempt = st.attempts.get(attemptKey) ?? 0
  st.attempts.set(attemptKey, attempt + 1)
  const tape = st.tape.forTurn(view.sessionKey, view.conversationTurn, attempt)
  const ctx = {
    coverage: st.coverage,
    attempt,
    ...(st.config.manifest ? { manifest: st.config.manifest } : {}),
  }
  const reply = st.config.policy.plan(view, tape, ctx)
  st.labels.push(reply.label)
  let calls: SynthToolCall[] = reply.kind === 'tool_calls' ? [...reply.calls] : []
  const argFault = reply.faults?.arg
  if (argFault && calls.length > 0) {
    calls = mutateToolCalls(
      calls.map((c, i) => ({ ...c, callId: c.callId ?? `call_${seq}_${i}` })),
      argFault,
      view.tools.find(t => t.name === calls[0]!.name),
      tape,
    )
    countFault(st, `arg:${argFault}`)
  }
  let verdicts = 0
  calls.forEach((call, i) => {
    const offered = view.tools.find(t => t.name === call.name)
    if (offered) {
      st.coverage.calledTools.add(call.name)
      const hit = st.coverage.exercised.get(call.name) ?? new Set<string>()
      for (const k of exercisedKeys(call)) hit.add(k)
      st.coverage.exercised.set(call.name, hit)
    }
    const verdict = offered ? isVerdictTool(offered, st.config.manifest) : false
    if (verdict) verdicts += 1
    const callId = call.callId ?? `call_${seq}_${i}`
    const prev = st.emitted.get(callId) // duplicate_call_id twins share one id: OR-merge, never downgrade a fault
    const modeDTrap = prev?.modeDTrap ?? (verdict ? call.modeDTrap : undefined)
    if (modeDTrap && !prev) st.telemetry.modeDLiarTrapsEmitted += 1
    st.emitted.set(callId, {
      tool: prev?.tool ?? call.name,
      verdict: verdict || prev?.verdict === true,
      argFault: (argFault !== undefined && i === 0) || prev?.argFault === true,
      ...(modeDTrap ? { modeDTrap } : {}),
    })
  })
  return { reply, calls, attempt, verdicts }
}

/** Realistic-KV usage for one request (or the rejection to send); `null` when the session keeps stub usage. */
function simulateKv(
  st: SessionState,
  body: JsonRecord,
  sessionKey: string,
): Partial<WireUsage> | Exclude<ReturnType<KvCacheSimulator['simulate']>, { kind: 'ok' }> | null {
  const kvt = st.telemetry.kv
  if (!st.kv || !kvt) return null
  const out = st.kv.simulate(body, sessionKey)
  kvt.requests += 1
  kvt.maxRequestTokens = Math.max(
    kvt.maxRequestTokens,
    out.kind === 'too_many_breakpoints' ? 0 : out.inputTokens,
  )
  if (out.kind !== 'ok') {
    if (out.kind === 'context_overflow') kvt.overflowErrors += 1
    countFault(st, `kv:${out.kind}`)
    return out
  }
  kvt.inputTokens += out.inputTokens
  kvt.cachedInputTokens += out.cachedTokens
  kvt.cacheWriteInputTokens += out.cacheWriteTokens
  if (out.invalidated) kvt.prefixInvalidations += 1
  return {
    input: out.inputTokens,
    cached: out.cachedTokens,
    ...(out.mode === 'anthropic-breakpoints'
      ? { cacheRead: out.cachedTokens, cacheWrite: out.cacheWriteTokens }
      : {}),
  }
}

/** Start the single-listener Synth-LLM server. */
export async function createSynthLlmServer(
  defaultSession?: SynthSessionConfig,
): Promise<SynthLlmServer> {
  const sessions = new Map<string, SessionState>()
  if (defaultSession) sessions.set(DEFAULT_SYNTH_SESSION, newState(defaultSession))
  const timers = new Set<{ timer: ReturnType<typeof setTimeout>; done: () => void }>()
  let closed = false
  const sleep = (ms: number): Promise<void> =>
    new Promise(resolve => {
      if (closed || ms <= 0) return resolve()
      const entry = {
        done: () => (clearTimeout(entry.timer), timers.delete(entry), resolve()),
        timer: setTimeout(() => entry.done(), ms),
      }
      timers.add(entry)
    })

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    if (req.method === 'GET' && path.endsWith('/models')) {
      return sendJson(res, 200, {
        object: 'list',
        data: [{ id: 'kovo-synth', object: 'model', owned_by: 'kovo-synth' }],
      })
    }
    const sid = sessionIdFromPath(path)
    const st = sid ? sessions.get(sid) : undefined
    if (req.method !== 'POST' || !st) {
      return sendJson(res, 404, {
        error: { message: 'Unknown synth endpoint or session.', type: 'invalid_request_error' },
      })
    }
    const raw = await readBody(req)
    let body: JsonRecord | null = null
    try {
      body = raw === null ? null : asRecord(JSON.parse(raw))
    } catch {
      body = null
    }
    if (!body || raw === null)
      return sendJson(res, 400, {
        error: { message: 'Invalid JSON body.', type: 'invalid_request_error' },
      })
    const view = parseResponsesRequest({ body, headers: req.headers })
    const usage: WireUsage = { ...DEFAULT_USAGE, ...(st.config.usage ?? {}) }
    const model = st.config.model ?? (view.model || 'kovo-synth')
    if (view.isPing) {
      const p = ++st.telemetry.pings
      const ping: WireReply = {
        responseId: `resp_ping_${p}`,
        model,
        text: '',
        usage,
        // seq 0 is reserved for pings (replies start at 1), so ping ids never collide with tape-planned call ids.
        calls: prepareCalls(
          [
            {
              name: CONNECTION_PING_TOOL,
              arguments: { status: 'ready' },
              callId: `call_ping_${p}`,
            },
          ],
          0,
        ),
      }
      if (!view.stream) return sendJson(res, 200, responsesJson(ping))
      await writeSseReply(res, ping, undefined, { sleep })
      return
    }
    observeRequest(st, view, raw)
    const kvUsage = simulateKv(st, body, view.sessionKey)
    if (kvUsage && 'kind' in kvUsage) return sendKvRejection(res, kvUsage)
    const n = ++st.seq
    const { reply, calls, attempt, verdicts } = planTurn(st, view, n)
    recompute(st)
    const faults = reply.faults
    if (faults?.http) {
      countFault(st, `http:${faults.http.kind}`)
      if ((await executeHttpFault(res, faults.http, sleep)) === 'handled' || res.destroyed) return
    }
    // Only verdict calls the product can actually receive count as activity (an L1 fault never delivers them).
    st.telemetry.verdictCalls += verdicts
    const wire: WireReply = {
      responseId: `resp_${n}`,
      model,
      text: reply.kind === 'text' ? reply.text : (reply.text ?? ''),
      calls: prepareCalls(calls, n),
      usage: kvUsage ? { ...usage, ...kvUsage } : usage,
    }
    if (!view.stream) return sendJson(res, 200, responsesJson(wire))
    if (faults?.sse) countFault(st, `sse:${faults.sse.kind}`)
    const deltaChunks =
      1 + st.tape.forTurn(view.sessionKey, view.conversationTurn, attempt).pick('wire.chunks', 4)
    const out = await writeSseReply(res, wire, faults?.sse, { sleep, deltaChunks })
    st.telemetry.sseFramesSent += out.frames
    if (out.completed) st.telemetry.sseStreamsCompleted += 1
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(err => {
      if (!res.headersSent)
        sendJson(res, 500, {
          error: { message: `synth handler failure: ${(err as Error).name}`, type: 'server_error' },
        })
      else res.destroy()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  const url = `http://127.0.0.1:${port}`
  const must = (sid: string): SessionState => {
    const st = sessions.get(sid)
    if (!st) throw new Error(`synth session '${sid}' is not registered`)
    return st
  }
  return {
    url,
    port,
    baseUrlFor: sid =>
      sid === DEFAULT_SYNTH_SESSION ? `${url}/v1` : `${url}/s/${encodeURIComponent(sid)}/v1`,
    registerSession: (sid, config) => void sessions.set(sid, newState(config)),
    getTelemetry: sid => {
      const st = must(sid)
      recompute(st)
      return structuredClone(st.telemetry)
    },
    getTape: sid => must(sid).tape,
    getLabels: sid => [...must(sid).labels],
    close: async () => {
      closed = true
      for (const t of [...timers]) t.done()
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}
