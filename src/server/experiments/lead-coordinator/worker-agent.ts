/**
 * Full-Stack LLM Worker Agent and LLM Coordinator steering turn for Experiment #5 (`lead-coordinator`).
 *
 * Strictly pure on top of `KovoScanRuntime` — zero direct network clients, socket imports, or
 * provider endpoints. Every HTTP exchange goes through `rt.broker.send`, every code read goes
 * through `rt.repo`, every LLM call goes through `rt.llm.complete`, and every confirmation verdict comes
 * strictly from `rt.kernel.prove`.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { areaOf, scalarFields } from './facts-leads-board.ts'
import type {
  BoardDigest,
  BoardEntry,
  BoardEntryKind,
  FactsLeadsBoard,
  LeadRole,
} from './facts-leads-board.ts'

export type LeadReasoningEffort = 'low' | 'medium' | 'high'

export interface LeadLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly arguments: string
  }
}

export interface LeadLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly name?: string
  readonly tool_call_id?: string
  readonly tool_calls?: readonly LeadLlmToolCall[]
}

export interface LeadLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface LeadLlmRequest {
  readonly messages: readonly LeadLlmMessage[]
  readonly tools?: readonly LeadLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  readonly temperature?: number
  readonly maxOutputTokens?: number
  readonly reasoningEffort?: LeadReasoningEffort
}

export interface LeadLlmResponse {
  readonly text: string
  readonly toolCalls: readonly LeadLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
    readonly costUsd: number
  }
  readonly model: string
}

export interface LeadLlmPort {
  readonly model: string
  complete(req: LeadLlmRequest): Promise<LeadLlmResponse>
  calls(): number
  spendUsd(): number
}

export interface LeadPersonaSummary {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}

export interface LeadRepoPort {
  readonly rootDir: string
  readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  listFiles?(prefix?: string): Promise<readonly string[]>
}

/** Structural extension of `KovoScanRuntime` satisfied by `HostedKovoScanRuntime` without importing `app/`. */
export interface LeadCoordinatorRuntime extends KovoScanRuntime {
  readonly personas?: readonly LeadPersonaSummary[]
  readonly llm?: LeadLlmPort | null
  readonly repo: LeadRepoPort | null
  readonly board?: FactsLeadsBoard
}

export interface WorkerSliceSpec {
  readonly id: string
  readonly kind: 'investigate' | 'chain' | 'variant_sweep' | 'lead_investigation'
  readonly area: string
  readonly ops: readonly {
    readonly method: string
    readonly pathTemplate: string
    readonly opId: string
  }[]
  readonly turn0Digest: BoardDigest
  readonly via?: string
  readonly goal?: string
  readonly oracleHint?: string
  readonly personas?: readonly string[]
}

export interface WorkerRuntimeState {
  readonly rt: LeadCoordinatorRuntime
  readonly board: FactsLeadsBoard
  readonly personas: readonly LeadPersonaSummary[]
  readonly primaryPersona: string
  readonly target: string
  readonly budgetUsd: number
  readonly ok2xxOps: Set<string>
  readonly confirmedOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
  sends: number
  sends2xx: number
  llmCalls: number
  budgetExhausted: boolean
}

export interface CoordinatorLlmDirective {
  readonly kind: 'dispatch_lead' | 'reprioritize' | 'retire_cold_area' | 'stop_early'
  readonly area?: string
  readonly title?: string
  readonly goal?: string
  readonly targetOp?: string
  readonly oracleHint?: string
  readonly personas?: readonly string[]
  readonly priority?: 'high' | 'normal' | 'low'
  readonly reason?: string
}

const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
const BODY_PREVIEW_BYTES = 2_048
const TOOL_OUTPUT_BYTES = 4_096
const WORKER_STEP_DEPTH = 12
const VALID_BOARD_KINDS = new Set<BoardEntryKind>([
  'auth_quirk',
  'confirmed_pattern',
  'chained_lead',
  'global_middleware',
  'dead_end',
  'cross_principal_access',
  'role_denial_pair',
  'unguarded_handler',
  'template_sink',
  'query_sink',
  'repo_fact',
  'investigation_lead',
])

const is2xx = (status: number): boolean => status >= 200 && status < 300

function isBudgetError(err: unknown): boolean {
  return err instanceof Error && err.name === 'LlmBudgetExceededError'
}

function previewString(raw: string, maxBytes: number): string {
  const buf = Buffer.from(raw, 'utf8')
  if (buf.byteLength <= maxBytes) return raw
  return `${buf.subarray(0, maxBytes).toString('utf8')}\n...[truncated ${buf.byteLength - maxBytes} bytes]`
}

function safeParseArgs(raw: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed === 'string') {
      const inner: unknown = JSON.parse(parsed)
      return inner && typeof inner === 'object' && !Array.isArray(inner)
        ? (inner as Record<string, unknown>)
        : {}
    }
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {}
  } catch {
    return {}
  }
}

/** Ensure tool call arguments stay strictly single-stringified JSON on turn 2+. */
function singleStringifiedCalls(calls: readonly LeadLlmToolCall[]): LeadLlmToolCall[] {
  return calls.map(c => {
    const parsed = safeParseArgs(c.function.arguments)
    const argsStr =
      Object.keys(parsed).length > 0 ? JSON.stringify(parsed) : c.function.arguments || '{}'
    return {
      id: c.id,
      type: 'function',
      function: { name: c.function.name, arguments: argsStr },
    }
  })
}

const WORKER_TOOLS: readonly LeadLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'http_request',
      description:
        'Send an in-scope HTTP request as a configured persona through the host broker. Returns status, exchangeId, headers summary, body preview, and extracted scalar fields.',
      parameters: {
        type: 'object',
        properties: {
          persona: { type: 'string', description: 'Persona id from the available personas list.' },
          method: { type: 'string', description: 'HTTP method (GET, POST, PUT, PATCH, DELETE).' },
          url: { type: 'string', description: 'Relative path or full in-scope URL.' },
          headers: { type: 'object', additionalProperties: { type: 'string' } },
          body: { type: 'string' },
          op_id: {
            type: 'string',
            description: 'Optional canonical operation key (e.g. "GET /api/items/{id}").',
          },
        },
        required: ['persona', 'method', 'url'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_repo_slice',
      description: 'Read a 1-based line range from a source file inside the attached repository.',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string' },
          start_line: { type: 'integer' },
          end_line: { type: 'integer' },
        },
        required: ['path', 'start_line', 'end_line'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_repo_files',
      description:
        'List source files in the attached repository (optionally scoped by directory prefix).',
      parameters: {
        type: 'object',
        properties: {
          prefix: { type: 'string' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'board_read',
      description:
        'Read entries from the shared Facts & Leads Board since a sequence number, plus observed link bindings.',
      parameters: {
        type: 'object',
        properties: {
          since_seq: { type: 'integer' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'board_post',
      description:
        'Post a typed fact or follow-up lead to the shared Facts & Leads Board so the Lead Coordinator and sibling workers can act on it.',
      parameters: {
        type: 'object',
        properties: {
          kind: {
            type: 'string',
            enum: [
              'cross_principal_access',
              'role_denial_pair',
              'unguarded_handler',
              'template_sink',
              'query_sink',
              'repo_fact',
              'chained_lead',
              'investigation_lead',
              'auth_quirk',
              'dead_end',
            ],
          },
          area: { type: 'string' },
          op_id: { type: 'string' },
          role: { type: 'string', enum: ['produces', 'consumes'] },
          links: { type: 'array', items: { type: 'string' } },
          bindings: { type: 'object', additionalProperties: { type: 'string' } },
          persona: { type: 'string' },
          oracle_hint: { type: 'string' },
          priority: { type: 'string', enum: ['high', 'normal', 'low'] },
          note: { type: 'string' },
        },
        required: ['kind', 'area'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'prove_finding',
      description:
        'Submit host-recorded exchangeIds to the confirmation kernel for an authoritative verdict (e.g. bola, idor, bfla, disclosure, cross_surface_pivot). Never self-assert findings.',
      parameters: {
        type: 'object',
        properties: {
          oracle: { type: 'string' },
          hypothesis: { type: 'string' },
          op_id: { type: 'string' },
          evidence_refs: { type: 'array', items: { type: 'string' } },
        },
        required: ['oracle', 'hypothesis', 'evidence_refs'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'finish_slice',
      description: 'Finish this worker slice and return a concise structured summary.',
      parameters: {
        type: 'object',
        properties: {
          summary: { type: 'string' },
        },
        required: ['summary'],
      },
    },
  },
]

const COORDINATOR_TOOLS: readonly LeadLlmToolDef[] = [
  {
    type: 'function',
    function: {
      name: 'dispatch_worker_lead',
      description:
        'Queue a prioritized investigation lead for a full-stack worker to verify across personas or cross-cutting code paths.',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string' },
          title: { type: 'string' },
          goal: { type: 'string' },
          target_op: { type: 'string' },
          oracle_hint: { type: 'string' },
          personas: { type: 'array', items: { type: 'string' } },
          priority: { type: 'string', enum: ['high', 'normal', 'low'] },
        },
        required: ['area', 'title', 'goal'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'reprioritize_area',
      description: 'Move pending slices in a promising route area to the front of the queue.',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string' },
          reason: { type: 'string' },
        },
        required: ['area'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'retire_cold_area',
      description: 'Retire an unpromising/404 route area so budget focuses on active surfaces.',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string' },
          reason: { type: 'string' },
        },
        required: ['area'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'stop_early',
      description:
        'Stop the scan early when all high-value hypotheses are resolved or budget is exhausted.',
      parameters: {
        type: 'object',
        properties: {
          reason: { type: 'string' },
        },
        required: ['reason'],
      },
    },
  },
]

function formatPersonaList(personas: readonly LeadPersonaSummary[]): string {
  return personas
    .map(
      p =>
        `${p.id}(auth=${p.authenticated ? 'yes' : 'no'},tenant=${p.tenant ?? 'none'},role=${p.role ?? 'none'})`,
    )
    .join(', ')
}

function buildWorkerSystemPrompt(state: WorkerRuntimeState, slice: WorkerSliceSpec): string {
  const lines = [
    'You are a Kovo defensive QA verification worker operating inside a strict host runtime.',
    'All network traffic goes through `http_request` (host broker), source inspection through `read_repo_slice`/`list_repo_files`, collaboration through `board_read`/`board_post`, and verification verdicts strictly through `prove_finding` (confirmation kernel).',
    `Target origin: ${state.target}`,
    `Configured personas (never invent credentials): ${formatPersonaList(state.personas)}`,
    `White-box repo attached: ${state.rt.repo ? 'yes' : 'no'}`,
    'Workflow: (1) inspect repo/board context, (2) send control + cross-principal/variant probes with configured authenticated personas and anonymous baseline, (3) post high-signal facts/leads (`cross_principal_access`, `role_denial_pair`, `unguarded_handler`, `template_sink`, `query_sink`, `chained_lead`, `investigation_lead`) to `board_post` whenever sibling workers or the Lead Coordinator should follow up, (4) submit control + probe + unauth exchangeIds to `prove_finding`, (5) call `finish_slice`.',
  ]
  if (slice.turn0Digest.text) {
    lines.push('', 'Turn-0 Facts & Leads Board Digest (prefix-stable):', slice.turn0Digest.text)
  }
  return lines.join('\n')
}

function buildWorkerAssignmentPrompt(slice: WorkerSliceSpec): string {
  const opsList = slice.ops.map(o => `${o.opId} (${o.method} ${o.pathTemplate})`).join(', ')
  return [
    `Slice: ${slice.id} (kind=${slice.kind}, area=${slice.area})`,
    opsList
      ? `Assigned operations: ${opsList}`
      : 'Assigned operations: inspect board & target area.',
    slice.via ? `Chained link key: ${slice.via}` : '',
    slice.oracleHint ? `Suggested verification oracle: ${slice.oracleHint}` : '',
    slice.personas && slice.personas.length > 0
      ? `Focus personas: ${slice.personas.join(', ')}`
      : '',
    slice.goal
      ? `Goal: ${slice.goal}`
      : 'Goal: investigate this area, post high-signal facts/leads, and verify any confirmed authorization or cross-surface issue through `prove_finding`.',
  ]
    .filter(Boolean)
    .join('\n')
}

async function executeWorkerTool(
  state: WorkerRuntimeState,
  slice: WorkerSliceSpec,
  call: LeadLlmToolCall,
): Promise<{ output: string; done: boolean }> {
  const name = call.function.name
  const args = safeParseArgs(call.function.arguments)
  state.rt.telemetry.recordCounter(`lead_coordinator.worker.tool.${name}`)

  if (name === 'finish_slice') {
    return {
      output: JSON.stringify({ ok: true, summary: String(args.summary ?? 'completed') }),
      done: true,
    }
  }

  if (name === 'http_request') {
    const persona = String(args.persona ?? state.primaryPersona)
    const method = String(args.method ?? 'GET').toUpperCase()
    const rawUrl = String(args.url ?? '/')
    const url = new URL(rawUrl, state.target).href
    const opId =
      typeof args.op_id === 'string' && args.op_id
        ? args.op_id
        : `${method} ${new URL(url).pathname}`
    const headers =
      args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)
        ? (args.headers as Record<string, string>)
        : undefined
    const body = typeof args.body === 'string' ? args.body : undefined
    try {
      const res = await state.rt.broker.send(persona, { method, url, headers, body })
      state.sends += 1
      if (is2xx(res.status)) {
        state.sends2xx += 1
        state.ok2xxOps.add(opId)
      }
      const exchangeId = res.headers[EXCHANGE_ID_HEADER] ?? null
      const scalars = is2xx(res.status) ? scalarFields(res.body) : {}
      const payload = {
        status: res.status,
        exchangeId,
        truncated: res.headers['x-kovo-truncated'] ?? null,
        contentType: res.headers['content-type'] ?? null,
        location: res.headers.location ?? null,
        scalars,
        bodyPreview: previewString(res.body, BODY_PREVIEW_BYTES),
      }
      return { output: previewString(JSON.stringify(payload), TOOL_OUTPUT_BYTES), done: false }
    } catch (err) {
      return {
        output: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
        done: false,
      }
    }
  }

  if (name === 'list_repo_files') {
    if (!state.rt.repo)
      return { output: JSON.stringify({ error: 'black-box run (no repo attached)' }), done: false }
    const prefix = typeof args.prefix === 'string' ? args.prefix : undefined
    const files = state.rt.repo.listFiles ? await state.rt.repo.listFiles(prefix) : []
    return { output: previewString(JSON.stringify({ files }), TOOL_OUTPUT_BYTES), done: false }
  }

  if (name === 'read_repo_slice') {
    if (!state.rt.repo)
      return { output: JSON.stringify({ error: 'black-box run (no repo attached)' }), done: false }
    const path = String(args.path ?? '')
    const startLine = Math.max(1, Number(args.start_line ?? 1) || 1)
    const endLine = Math.max(startLine, Number(args.end_line ?? startLine + 80) || startLine + 80)
    try {
      const content = await state.rt.repo.readSlice(path, startLine, endLine)
      return {
        output: previewString(
          JSON.stringify({ path, startLine, endLine, content }),
          TOOL_OUTPUT_BYTES,
        ),
        done: false,
      }
    } catch (err) {
      return {
        output: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
        done: false,
      }
    }
  }

  if (name === 'board_read') {
    const sinceSeq = Math.max(0, Number(args.since_seq ?? 0) || 0)
    const entries = state.board.readSince(sinceSeq).map(e => ({
      seq: e.seq,
      kind: e.kind,
      area: e.area,
      opId: e.opId,
      role: e.role,
      persona: e.persona,
      oracleHint: e.oracleHint,
      links: e.links,
      note: e.note,
    }))
    const bindings = Object.fromEntries(state.board.producedBindings())
    return {
      output: previewString(
        JSON.stringify({ headSeq: state.board.headSeq, entries, bindings }),
        TOOL_OUTPUT_BYTES,
      ),
      done: false,
    }
  }

  if (name === 'board_post') {
    const rawKind = String(args.kind ?? 'repo_fact') as BoardEntryKind
    const kind: BoardEntryKind = VALID_BOARD_KINDS.has(rawKind) ? rawKind : 'repo_fact'
    const area = typeof args.area === 'string' && args.area ? args.area : slice.area
    const links = Array.isArray(args.links)
      ? args.links.filter((x): x is string => typeof x === 'string')
      : undefined
    const bindings =
      args.bindings && typeof args.bindings === 'object' && !Array.isArray(args.bindings)
        ? Object.fromEntries(
            Object.entries(args.bindings as Record<string, unknown>).map(([k, v]) => [
              k,
              String(v),
            ]),
          )
        : undefined
    const role: LeadRole | undefined =
      args.role === 'produces' || args.role === 'consumes' ? args.role : undefined
    const priority =
      args.priority === 'high' || args.priority === 'normal' || args.priority === 'low'
        ? args.priority
        : undefined
    const posted = state.board.post({
      kind,
      sliceId: slice.id,
      area: area.startsWith('/') ? area : areaOf(area),
      ...(typeof args.op_id === 'string' && args.op_id ? { opId: args.op_id } : {}),
      ...(role ? { role } : {}),
      ...(links ? { links } : {}),
      ...(bindings ? { bindings } : {}),
      ...(typeof args.persona === 'string' && args.persona ? { persona: args.persona } : {}),
      ...(typeof args.oracle_hint === 'string' && args.oracle_hint
        ? { oracleHint: args.oracle_hint }
        : {}),
      ...(priority ? { priority } : {}),
      ...(typeof args.note === 'string' && args.note ? { note: args.note } : {}),
    })
    return {
      output: JSON.stringify({ posted: true, seq: posted.seq, kind: posted.kind }),
      done: false,
    }
  }

  if (name === 'prove_finding') {
    const oracle = String(args.oracle ?? '')
    const hypothesis = String(args.hypothesis ?? '')
    const opId =
      typeof args.op_id === 'string' && args.op_id ? args.op_id : `${oracle}:${slice.area}`
    const evidenceRefs = Array.isArray(args.evidence_refs)
      ? args.evidence_refs.filter((x): x is string => typeof x === 'string' && x.length > 0)
      : []
    const dedupeKey = `${oracle}|${opId}`
    if (state.confirmedOps.has(dedupeKey) || state.confirmedOps.has(opId)) {
      // Dedupe only: the kernel verdict for this op was already recorded; never re-mint one here.
      return { output: JSON.stringify({ alreadyConfirmed: true, opId }), done: false }
    }
    const verdict = await state.rt.kernel.prove({ oracle, hypothesis, opId, evidenceRefs })
    state.rt.telemetry.recordCounter(
      `lead_coordinator.prove.${verdict.confirmed ? 'confirmed' : verdict.reasonCode}`,
    )
    if (verdict.confirmed) {
      state.confirmedOps.add(dedupeKey)
      state.confirmedOps.add(opId)
      state.confirmedByOracle[verdict.oracle] = (state.confirmedByOracle[verdict.oracle] ?? 0) + 1
      state.board.post({
        kind: 'confirmed_pattern',
        sliceId: slice.id,
        area: slice.area,
        opId,
        note: verdict.oracle,
      })
    }
    return { output: JSON.stringify(verdict), done: false }
  }

  return { output: JSON.stringify({ error: `unknown tool '${name}'` }), done: false }
}

/** Run one full-stack LLM worker slice loop over `KovoScanRuntime`. */
export async function runWorkerAgentSlice(
  state: WorkerRuntimeState,
  slice: WorkerSliceSpec,
): Promise<void> {
  const llm = state.rt.llm
  if (!llm || state.budgetExhausted) return

  const messages: LeadLlmMessage[] = [
    { role: 'system', content: buildWorkerSystemPrompt(state, slice) },
    { role: 'user', content: buildWorkerAssignmentPrompt(slice) },
  ]

  for (let step = 0; step < WORKER_STEP_DEPTH; step += 1) {
    if (state.rt.telemetry.spendUsd() >= state.budgetUsd) {
      state.budgetExhausted = true
      return
    }
    let res: LeadLlmResponse
    try {
      res = await llm.complete({
        messages,
        tools: WORKER_TOOLS,
        toolChoice: 'auto',
        reasoningEffort: 'medium',
      })
    } catch (err) {
      if (isBudgetError(err)) {
        state.budgetExhausted = true
        return
      }
      state.rt.telemetry.recordCounter('lead_coordinator.worker.llm_error')
      return
    }
    state.llmCalls += 1
    state.rt.telemetry.recordCounter('lead_coordinator.llm_calls')

    if (res.toolCalls.length === 0) return

    const normalizedCalls = singleStringifiedCalls(res.toolCalls)
    messages.push({
      role: 'assistant',
      content: res.text || null,
      tool_calls: normalizedCalls,
    })

    let finished = false
    for (const call of normalizedCalls) {
      const { output, done } = await executeWorkerTool(state, slice, call)
      messages.push({ role: 'tool', tool_call_id: call.id, content: output })
      if (done) finished = true
    }
    if (finished) return
  }
}

/** Run one event-driven Lead Coordinator LLM steering turn on a wake event. */
export async function runCoordinatorLlmTurn(
  state: WorkerRuntimeState,
  wake: {
    readonly reason: 'post_bootstrap' | 'bulletin' | 'spend_checkpoint'
    readonly fresh: readonly BoardEntry[]
    readonly digest: BoardDigest
    readonly spendUsd: number
    readonly budgetUsd: number
    readonly knownOps: readonly string[]
  },
): Promise<CoordinatorLlmDirective[]> {
  const llm = state.rt.llm
  if (!llm || state.budgetExhausted) return []
  if (wake.spendUsd >= wake.budgetUsd) {
    state.budgetExhausted = true
    return [{ kind: 'stop_early', reason: 'spend_budget_exhausted' }]
  }

  const freshSummary = wake.fresh
    .map(
      e =>
        `#${e.seq} ${e.kind} area=${e.area}${e.opId ? ` op=${e.opId}` : ''}${e.persona ? ` persona=${e.persona}` : ''}${e.oracleHint ? ` oracle=${e.oracleHint}` : ''}${e.note ? ` note=${e.note}` : ''}`,
    )
    .join('\n')

  const systemPrompt = [
    'You are the Event-Driven Lead Coordinator for a defensive Kovo web-application verification scan.',
    'Review the shared Facts & Leads Board and issue targeted steering tool calls (`dispatch_worker_lead`, `reprioritize_area`, `retire_cold_area`, `stop_early`) for full-stack worker agents.',
    `Target: ${state.target}`,
    `Configured personas: ${formatPersonaList(state.personas)}`,
    'When a worker posts a high-signal fact (`cross_principal_access`, `role_denial_pair`, `unguarded_handler`, `template_sink`, `query_sink`, or `investigation_lead`), dispatch a concrete follow-up lead naming the area, target op, personas to contrast, and verification oracle.',
  ].join('\n')

  const userPrompt = [
    `Wake reason: ${wake.reason} | Spend: $${wake.spendUsd.toFixed(4)} / $${wake.budgetUsd.toFixed(4)}`,
    `Known operations (${wake.knownOps.length}): ${wake.knownOps.join(', ') || '(none yet)'}`,
    '',
    'Board digest:',
    wake.digest.text || '(empty)',
    '',
    'Fresh bulletins since last wake:',
    freshSummary || '(none)',
  ].join('\n')

  const effort: LeadReasoningEffort =
    wake.reason === 'spend_checkpoint'
      ? 'low'
      : wake.reason === 'post_bootstrap' && state.rt.repo !== null
        ? 'high'
        : 'medium'

  let res: LeadLlmResponse
  try {
    res = await llm.complete({
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
      tools: COORDINATOR_TOOLS,
      toolChoice: 'auto',
      reasoningEffort: effort,
    })
  } catch (err) {
    if (isBudgetError(err)) {
      state.budgetExhausted = true
      return [{ kind: 'stop_early', reason: 'spend_budget_exhausted' }]
    }
    state.rt.telemetry.recordCounter('lead_coordinator.coordinator.llm_error')
    return []
  }

  state.llmCalls += 1
  state.rt.telemetry.recordCounter('lead_coordinator.llm_calls')

  const directives: CoordinatorLlmDirective[] = []
  for (const call of res.toolCalls) {
    const args = safeParseArgs(call.function.arguments)
    if (call.function.name === 'dispatch_worker_lead') {
      const area = typeof args.area === 'string' && args.area ? args.area : '/'
      const title =
        typeof args.title === 'string' && args.title ? args.title : `investigate ${area}`
      const goal = typeof args.goal === 'string' && args.goal ? args.goal : title
      const personas = Array.isArray(args.personas)
        ? args.personas.filter((p): p is string => typeof p === 'string' && p.length > 0)
        : undefined
      const priority =
        args.priority === 'high' || args.priority === 'normal' || args.priority === 'low'
          ? args.priority
          : 'high'
      directives.push({
        kind: 'dispatch_lead',
        area: area.startsWith('/') ? area : areaOf(area),
        title,
        goal,
        ...(typeof args.target_op === 'string' && args.target_op
          ? { targetOp: args.target_op }
          : {}),
        ...(typeof args.oracle_hint === 'string' && args.oracle_hint
          ? { oracleHint: args.oracle_hint }
          : {}),
        ...(personas && personas.length > 0 ? { personas } : {}),
        priority,
      })
    } else if (call.function.name === 'reprioritize_area' && typeof args.area === 'string') {
      directives.push({ kind: 'reprioritize', area: args.area })
    } else if (call.function.name === 'retire_cold_area' && typeof args.area === 'string') {
      directives.push({ kind: 'retire_cold_area', area: args.area })
    } else if (call.function.name === 'stop_early') {
      directives.push({
        kind: 'stop_early',
        reason: typeof args.reason === 'string' && args.reason ? args.reason : 'coordinator_stop',
      })
    }
  }
  return directives
}
