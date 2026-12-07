/**
 * C17 Cutover — THE single declarative tool registry for the Flash Swarm engine.
 *
 * Every sharp primitive is declared ONCE here (provider schema, kind, audience, counter slot, prompt rule).
 * Redundant legacy verdict tools (`verify_chain`, `verify_claim`, `run_experiment`, `submit_verify_script`,
 * `verify_corroborated`, `prove_hypothesis`) and retired waterfall tools (`submit_specialist_leads`,
 * `submit_whitebox_hypotheses`, `read_app_files`, `fork_branch`) are deleted in this cutover:
 *
 *   - `OPTION7_PI_TOOLS` (`live-turn-driver.ts`) lists these schema consts statically for `check-seam-reachability.ts`;
 *   - `VERDICT_TOOLS` is strictly `new Set(['verify_finding'])`;
 *   - `InvestigatorAction` and `Option7ToolMixCounts` are inferred directly from this table.
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, bool, map, num, obj, opt, str, unknown, type Static } from '@earendil-works/pi-schema'
import type { NonProbeArm } from '../option7-coordinator.ts'
import { FORK_FROM_SCHEMA, SWAP_ENTITY_ID_SCHEMA } from '../captured-fork-source.ts'
import { READ_CALL_CHAIN_TOOL } from '../code-auditor-callchain-pack.ts'
import { RUN_SANDBOX_SCRIPT_PI_TOOL } from '../sandbox-repl.ts'
import { VERIFY_FINDING_PI_TOOL } from './verify-finding.ts'

export { RUN_SANDBOX_SCRIPT_PI_TOOL, VERIFY_FINDING_PI_TOOL }

export const HTTP_SEND_TOOL = {
  name: 'http_send' as const,
  description:
    'Send one scoped HTTP probe as an approved principal or minted capability. Supports opaque cap:cap<N> handle substitution in path/query/headers/body and duplicateKeyEntries for JSON duplicate-key serialization. NEVER pass Cookie or Authorization in headers — the broker ' +
    'enforces header ownership; authenticate via principalId (persona, e.g. user-a / user-b / anon). A persona is valid ONLY on its listed origins; use principalId="anon" elsewhere. arm: "setup" | "control" marks a non-probe victim-setup / privileged-control request — ' +
    'REQUIRED for [SETUP_CONTROL_ONLY] personas (never a verify terminal); omit it on attacker probes. ' +
    'forkFrom: {captureId} (ctx.captured()) | {hostExchangeId} re-sends that captured request as principalId (method/path/' +
    'headers/body default to it; credentials re-bound) with patch: {slot: value} and swapEntityId: {from?, to} edits.',
  parameters: obj({
    principalId: str(),
    origin: opt(str()),
    method: opt(str()),
    path: opt(str()),
    headers: opt(map(str())),
    query: opt(map(str())),
    body: opt(str()),
    duplicateKeyEntries: opt(arr(arr(unknown()))),
    capabilityId: opt(str()),
    arm: opt(str()),
    forkFrom: opt(FORK_FROM_SCHEMA),
    patch: opt(map(unknown())),
    swapEntityId: opt(SWAP_ENTITY_ID_SCHEMA),
  }),
} satisfies Tool

export const INSPECT_EXCHANGE_TOOL = {
  name: 'inspect_exchange' as const,
  description:
    'Read the FULL redacted response body of a recorded exchange (zero wire traffic). Pass jsonPath ($-rooted dot/bracket, e.g. "$.data.createNote.id" or "$[0].result.data.json.id") for one exact value, or page the raw body with offset/limit (default 4096, max 16384 chars).',
  parameters: obj({
    exchangeId: str(),
    jsonPath: opt(str()),
    offset: opt(num()),
    limit: opt(num()),
  }),
} satisfies Tool

export const HMAC_SIGN_TOOL = {
  name: 'hmac_sign' as const,
  description:
    'Compute a host-side HMAC digest (sha256/sha512, hex/base64) using a vaulted signing_key capabilityId without exposing raw key material.',
  parameters: obj({
    capabilityId: str(),
    message: str(),
    algorithm: opt(str()),
    encoding: opt(str()),
  }),
} satisfies Tool

export const RACE_BURST_TOOL = {
  name: 'race_burst' as const,
  description:
    'Send a synchronized concurrent HTTP burst (broker-scoped) against one target URL as an approved principal or minted capability. NEVER pass Cookie or Authorization in headers; authenticate via principalId on an origin that persona is valid for.',
  parameters: obj({
    principalId: str(),
    url: str(),
    method: opt(str()),
    headers: opt(map(str())),
    body: opt(str()),
    count: opt(num()),
    duplicateKeyEntries: opt(arr(arr(unknown()))),
    capabilityId: opt(str()),
  }),
} satisfies Tool

export const MINT_CANARY_TOOL = {
  name: 'mint_canary' as const,
  description:
    'Mint a host canary. Default: a unique out-of-band (OOB) HTTP + DNS canary URL (host CanaryBroker) for webhook, URL-fetcher, or PDF renderer SSRF verification. purpose "victim_seed" (or "attacker_mutation") with principalId = the owning persona returns a tenancy canary token.',
  parameters: obj({
    label: opt(str()),
    purpose: opt(str()),
    origin: opt(str()),
    principalId: opt(str()),
  }),
} satisfies Tool

export const CHECK_CANARY_TOOL = {
  name: 'check_canary' as const,
  description:
    'Check the host CanaryBroker for recorded HTTP or DNS callbacks on a token previously returned by mint_canary.',
  parameters: obj({ token: str() }),
} satisfies Tool

export const BROWSER_VERIFY_TOOL = {
  name: 'browser_verify' as const,
  description:
    'Navigate an approved target URL in the host-scoped Playwright browser to verify DOM execution sentinels (stored/reflected XSS, CSRF) or off-origin redirect behavior.',
  parameters: obj({
    url: opt(str()),
    origin: opt(str()),
    path: opt(str()),
    principalId: opt(str()),
    waitForSelector: opt(str()),
    expectedSentinel: opt(str()),
    timeoutMs: opt(num()),
  }),
} satisfies Tool

export const READ_SOURCE_TOOL = {
  name: 'read_source' as const,
  description:
    'Read a white-box repository source file (repoDir-jailed) whole: up to 800 numbered lines / 48 KB per call (maxLines narrows ' +
    'the window; past that, page with startLine = the returned nextStartLine); a startLine-only read extends to the end of the ' +
    'enclosing block. A directory path returns a cursor-paged sibling-file listing (offset / cursor from nextCursor, pageSize; default 120 per page).',
  parameters: obj({
    path: str(),
    startLine: opt(num()),
    endLine: opt(num()),
    maxLines: opt(num()),
    offset: opt(num()),
    cursor: opt(str()),
    pageSize: opt(num()),
  }),
} satisfies Tool

export const GREP_SOURCE_TOOL = {
  name: 'grep_source' as const,
  description:
    'Case-insensitive search across white-box repository source files: literal substring by default, or regex: true for a ' +
    'linear-time pattern (., [classes], \\d \\w \\s, ^ $, (groups), |, * + ? {m,n}; no backreferences / lookaround). ' +
    'Cursor-paged: default 25 hits per page, pageSize up to 60 (maxMatches is a legacy alias). Returns { matches, nextCursor, hasMore, totalMatches }.',
  parameters: obj({
    query: str(),
    regex: opt(bool()),
    pathPrefix: opt(str()),
    maxMatches: opt(num()),
    offset: opt(num()),
    cursor: opt(str()),
    pageSize: opt(num()),
  }),
} satisfies Tool

export const REPO_BASH_TOOL = {
  name: 'repo_bash' as const,
  description:
    'Run one read-only bash command in the sandboxed white-box repository at /repos ' +
    '(cwd is relative to /repos). Builtins: rg, grep, find, jq, awk, sed, head, tail, wc, ' +
    'sort, uniq, cut, tr, xargs, ls, cat, tree, pipes, loops, variables. ' +
    'No network, no repo writes, no python/node; output capped at 16 KiB, timeoutMs 1000-30000.',
  parameters: obj({ command: str(), cwd: opt(str()), timeoutMs: opt(num()) }),
} satisfies Tool

export const CODE_GRAPH_TOOL = {
  name: 'code_graph' as const,
  description:
    'Bounded zero-shell code-graph query over the white-box repository (repo root is host-bound; never chosen by you). action: definitions (symbol, optional language) | callers (symbol) | route_handler (routeHint, e.g. "GET /api/orders/:id") | middleware_chain (file, symbol) | stats.',
  parameters: obj({
    action: str(),
    symbol: opt(str()),
    language: opt(str()),
    routeHint: opt(str()),
    file: opt(str()),
    maxResults: opt(num()),
  }),
} satisfies Tool

export const SPAWN_WORKER_TOOL = {
  name: 'spawn_worker' as const,
  description:
    'Enqueue an asynchronous non-blocking swarm worker (returns a workerId immediately; never blocks this turn). Use to fan out parallel AuthZ or non-AuthZ investigations on side leads or sibling routes.',
  parameters: obj({
    role: opt(str()),
    brief: str(),
    origin: opt(str()),
    module: opt(str()),
  }),
} satisfies Tool

export const CLAIM_WORK_TOOL = {
  name: 'claim_work' as const,
  description:
    'Atomically claim an (origin, module) work unit on the shared SwarmBlackboard so sibling workers avoid duplicating effort.',
  parameters: obj({
    origin: str(),
    module: str(),
  }),
} satisfies Tool

export const REPO_SEARCH_TOOL = {
  name: 'repo_search' as const,
  description:
    'Query the read-only AppKnowledgeIndex (live routes, static routes, guard asymmetries, ORM obligations, role premises, GraphQL SDL operations, Next.js Server Actions, CodeGraph handlers).',
  parameters: obj({
    text: opt(str()),
    kinds: opt(arr(str())),
    origin: opt(str()),
    method: opt(str()),
    pathPrefix: opt(str()),
    file: opt(str()),
    limit: opt(num()),
  }),
} satisfies Tool

export const RECORD_RECIPE_TOOL = {
  name: 'record_recipe' as const,
  description:
    'Publish a discovered entity-creation wire recipe onto the shared SwarmBlackboard so every worker can reuse it.',
  parameters: obj({
    entity: str(),
    origin: str(),
    method: str(),
    pathTemplate: str(),
    producedIdField: opt(str()),
  }),
} satisfies Tool

export const COMPLETE_TOOL = {
  name: 'complete' as const,
  description:
    'Finish the current swarm worker investigation once hypotheses are confirmed or refuted.',
  parameters: obj({ reason: opt(str()), summary: opt(str()) }),
} satisfies Tool

// ---- Byte-stable operating rules (rendered by `prompt-views.ts` via `toolPromptRules`) ----
const INSPECT_EXCHANGE_RULE =
  '- Truncated preview (bodyTruncated): inspect_exchange({"exchangeId":"<hostExchangeId>","jsonPath":"$.data.createNote.id"}) reads the full redacted body (exact path, or offset/limit pages); never guess ids.'
const SANDBOX_REPL_RULE =
  '- Multi-step exploration: run_sandbox_script({"code":"async (ctx) => { ... }"}) ' +
  'runs TypeScript in a pooled --network none sandbox with ctx.http, ctx.race, ctx.browser, ' +
  'ctx.oast, ctx.canary, ctx.deriveCredential, ctx.repos.read/list and returns scriptRunId + ' +
  'verbatim hostExchangeIds for verify_finding.'
const SPAWN_WORKER_RULE =
  '- Parallel fan-out: spawn_worker({"brief":"...","origin":"...","module":"..."}) enqueues a sibling worker asynchronously (non-blocking); confirmed findings also auto-spawn a Sibling-Sweep worker.'

type ToolKind = 'probe' | 'read' | 'verdict' | 'control'
type ToolAudience = 'investigator' | 'swarm'
type CounterKey = 'core' | 'eager' | 'lazy'
type ToolGate = 'source' | 'repo_bash' | 'oracle_host' | 'code_graph' | 'sandbox_repl'

interface ToolSpec<S extends Tool = Tool, C extends CounterKey | null = CounterKey | null> {
  readonly schema: S
  readonly kind: ToolKind
  readonly audiences: readonly ToolAudience[]
  readonly counterKey: C
  readonly gate?: ToolGate
  readonly promptRule?: string
}

const def = <S extends Tool, const C extends CounterKey | null>(
  schema: S,
  kind: ToolKind,
  audiences: readonly ToolAudience[],
  counterKey: C,
  extra: Pick<ToolSpec, 'gate' | 'promptRule'> = {},
): ToolSpec<S, C> => ({ schema, kind, audiences, counterKey, ...extra })

const ALL: readonly ToolAudience[] = ['investigator', 'swarm']

/** THE registry. Order is load-bearing: every derived surface lists tools in this order. */
const TOOL_SPECS = [
  def(HTTP_SEND_TOOL, 'probe', ALL, 'core'),
  def(INSPECT_EXCHANGE_TOOL, 'read', ALL, 'core', { promptRule: INSPECT_EXCHANGE_RULE }),
  def(RUN_SANDBOX_SCRIPT_PI_TOOL, 'probe', ALL, 'core', {
    gate: 'sandbox_repl',
    promptRule: SANDBOX_REPL_RULE,
  }),
  def(VERIFY_FINDING_PI_TOOL, 'verdict', ALL, 'core'),
  def(SPAWN_WORKER_TOOL, 'control', ['swarm'], 'core', { promptRule: SPAWN_WORKER_RULE }),
  def(CLAIM_WORK_TOOL, 'control', ['swarm'], null),
  def(REPO_SEARCH_TOOL, 'read', ALL, 'core'),
  def(RECORD_RECIPE_TOOL, 'control', ['swarm'], null),
  def(HMAC_SIGN_TOOL, 'probe', ALL, 'eager'),
  def(RACE_BURST_TOOL, 'probe', ALL, 'core'),
  def(MINT_CANARY_TOOL, 'probe', ALL, 'eager', { gate: 'oracle_host' }),
  def(CHECK_CANARY_TOOL, 'read', ALL, 'eager', { gate: 'oracle_host' }),
  def(BROWSER_VERIFY_TOOL, 'probe', ALL, 'eager', { gate: 'oracle_host' }),
  def(READ_SOURCE_TOOL, 'read', ALL, 'core', { gate: 'source' }),
  def(GREP_SOURCE_TOOL, 'read', ALL, 'core', { gate: 'source' }),
  def(REPO_BASH_TOOL, 'read', ALL, 'core', { gate: 'repo_bash' }),
  def(CODE_GRAPH_TOOL, 'read', ALL, 'eager', { gate: 'code_graph' }),
  // Code Auditor context pack: offered on the auditor surface (`codeAuditorToolNames`), not on hunter turns.
  def(READ_CALL_CHAIN_TOOL, 'read', ['investigator'], 'lazy', { gate: 'source' }),
  def(COMPLETE_TOOL, 'control', ALL, null),
] as const

type Spec = (typeof TOOL_SPECS)[number]
type ToolName = Spec['schema']['name']
const SPEC_BY_NAME: ReadonlyMap<string, Spec> = new Map(TOOL_SPECS.map(s => [s.schema.name, s]))
const namesWhere = (pred: (spec: Spec) => boolean): readonly ToolName[] =>
  Object.freeze(TOOL_SPECS.filter(pred).map(s => s.schema.name))

/** THE single verdict-bearing tool set (`verify_finding`). */
export const VERDICT_TOOLS: ReadonlySet<string> = new Set(namesWhere(s => s.kind === 'verdict'))

/** Investigator / swarm surface for a run: ungated tools plus every tool whose run capability is present. */
export const investigatorToolNames = (
  gates: Readonly<Record<ToolGate, boolean>>,
): readonly string[] =>
  namesWhere(s => s.audiences.includes('swarm') && (s.gate === undefined || gates[s.gate]))

/**
 * Pure repo-source inspection tools (source / code-graph gated reads, no wire, no shared state): a turn's consecutive
 * calls of these may run concurrently (`runTurnActionsOrdered`).
 */
export const PARALLEL_SAFE_READ_TOOLS: ReadonlySet<string> = new Set(
  namesWhere(s => s.kind === 'read' && (s.gate === 'source' || s.gate === 'code_graph')),
)

/**
 * Execute one turn's tool calls: each maximal run of consecutive `PARALLEL_SAFE_READ_TOOLS` calls executes
 * concurrently, every other call strictly in order after the batch before it settles. Results come back in call
 * order (deterministic transcript rows whatever the completion order); the first rejection propagates once its batch
 * settles, with `settled` holding the in-order results that precede it (unwound-call accounting).
 */
export async function runTurnActionsOrdered<A extends { readonly tool: string }>(
  actions: readonly A[],
  execute: (action: A) => Promise<string>,
  settled: string[] = [],
): Promise<string[]> {
  for (let i = 0; i < actions.length;) {
    let end = i + 1
    if (PARALLEL_SAFE_READ_TOOLS.has(actions[i]!.tool))
      while (end < actions.length && PARALLEL_SAFE_READ_TOOLS.has(actions[end]!.tool)) end += 1
    const batch = await Promise.allSettled(actions.slice(i, end).map(a => execute(a)))
    for (const r of batch) {
      if (r.status === 'rejected') throw r.reason
      settled.push(r.value)
    }
    i = end
  }
  return settled
}

/** Byte-stable operating rules of every tool that declares one, in registry order. */
export const toolPromptRules = (): readonly string[] =>
  TOOL_SPECS.flatMap(s => (s.promptRule ? [s.promptRule] : []))

type CountedName<C extends CounterKey> = Extract<Spec, { readonly counterKey: C }>['schema']['name']
export type Option7ToolMixCounts = Readonly<
  Record<CountedName<'core'>, number> & Partial<Record<CountedName<'eager' | 'lazy'>, number>>
>
type ToolCounters = Record<CountedName<'core' | 'eager'>, number> &
  Partial<Record<CountedName<'lazy'>, number>>

/** Fresh run counters: every `core` / `eager` slot at zero. */
export const initialToolCounts = (): ToolCounters =>
  Object.fromEntries(
    TOOL_SPECS.filter(s => s.counterKey === 'core' || s.counterKey === 'eager').map(s => [
      s.schema.name,
      0,
    ]),
  ) as ToolCounters

/** Count one executed call of a counted tool (uncounted / unknown tools are ignored). */
export function bumpToolCount(counts: ToolCounters, tool: string): void {
  if (!SPEC_BY_NAME.get(tool)?.counterKey) return
  const slots: Partial<Record<string, number>> = counts
  slots[tool] = (slots[tool] ?? 0) + 1
}

type DuplicateKeyEntries = {
  readonly duplicateKeyEntries?: ReadonlyArray<readonly [string, unknown]>
}
interface ArgRefinements {
  readonly http_send: { readonly arm?: NonProbeArm } & DuplicateKeyEntries
  readonly race_burst: DuplicateKeyEntries
  readonly hmac_sign: {
    readonly algorithm?: 'sha256' | 'sha512'
    readonly encoding?: 'hex' | 'base64'
  }
}
type ActionOf<S> = S extends { readonly schema: infer T extends Tool }
  ? Readonly<
      { tool: T['name']; callId?: string } & Omit<
        Static<T['parameters']>,
        keyof RefinementOf<T['name']>
      >
    > &
      RefinementOf<T['name']>
  : never
type RefinementOf<N> = N extends keyof ArgRefinements ? ArgRefinements[N] : {}

/** Typed model tool call: one variant per registered tool, arguments inferred from its provider schema. */
export type InvestigatorAction = ActionOf<Spec>

export function malformedToolArgsSummary(action: {
  readonly tool: string
  readonly argumentsError?: unknown
}): string | undefined {
  if (typeof action.argumentsError !== 'string') return undefined
  return JSON.stringify({
    ok: false,
    tool: action.tool,
    errorCode: 'TOOL_ARGS_MALFORMED',
    wireSent: false,
    message: action.argumentsError,
    hint: 'The tool did not run. Re-issue this call with complete, valid JSON arguments.',
  })
}

export function parseToolSummary(summary: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(summary)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}
