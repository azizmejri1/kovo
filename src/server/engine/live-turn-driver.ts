/**
 * V9-B2 Live Turn Driver — wraps `providerPool` + `ProviderCircuitBreakerRouter` for the Option 7
 * investigator loop with bounded per-turn stall timeouts (derived from `resolveProviderRuntimePolicy`
 * `noTokenWatchdogMs`, never the 180s worker ceiling) and full-turn failover across all candidate
 * profiles (including mid-stream SSE stalls after `start` / partial deltas).
 *
 * Provider health is RUN-scoped (`runProviderCircuit`): every parallel hunter / planner / asset turn of a
 * run shares one circuit, so a sibling's stall / 429 / repeated 5xx cools that profile for everyone. Each
 * failover hop re-routes through the shared circuit (a profile cooled mid-turn is skipped in 0ms), and a
 * stall trip preempts sibling attempts still waiting on the same profile without any streamed content.
 */
import type { JsonObject, Message, Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, unknown } from '@earendil-works/pi-schema'
import {
  FAILOVER_FIRST_EVENT_SWITCH_MS, FAILOVER_IDLE_SWITCH_MS, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS,
  providerOptionsFor, resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { resolveV9GlobalTurnBudget } from '../run-safety-budgets.ts'
import { recordProfileFailure, recordProfileSuccess, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, classifyProviderFailure, ProviderFailureError, providerPool } from '../runtime/llm/provider.ts'
import type { Run, Store } from '../store.ts'
import { createKvPrefixGuard, type KvPrefixTelemetry } from './branch-compaction.ts'
import { CASSETTE_PLAYBACK_ENV, CASSETTE_RECORD_ENV, createCassettePlayer, createCassetteRecorder } from './cassette.ts'
import type { ContextMessage } from './context-fork.ts'
import { attachAssistantOutput } from './live-transcript-writer.ts'
import type { InvestigatorAction, Option7TurnDriver, Option7TurnRequest } from './option7-coordinator.ts'
import { expandOption7ToolSurface, PROVE_HYPOTHESIS_PI_TOOL } from './option7-prove-hypothesis.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-breaker.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'

export interface V9TurnTimeoutOverrides {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

export interface V9TurnDriverMetrics {
  costUsd: number
  tokens: number
  terminationReason: 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'
  /** Immutable messages[0..1] KV-cache prefix telemetry (`kvPrefixHash`, `kvPrefixStable`, `kvPrefixMutations` must stay 0). */
  kvPrefix?: KvPrefixTelemetry
}

export interface V9TurnDriverDeps {
  readonly storage: Store
  readonly signal: AbortSignal
  readonly run: Run
  readonly pool: readonly ResolvedModelProfile[]
  /** Optional `'reasoning'` model pool for specialist auditors & Tier-2 `ProofSynthesizer` (falls back to `pool` if empty). */
  readonly reasoningPool?: readonly ResolvedModelProfile[]
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9TurnDriverMetrics
  readonly deadlineMs: number
  readonly maxDurationMs?: number
  /** Run USD ceiling scaling the global turn backstop (default: the run row's `budgetUsd`). */
  readonly budgetUsd?: number
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly checkRunLimit: () => V9TurnDriverMetrics['terminationReason'] | null
  readonly assertRunLimit: () => void
}

const MAX_NON_REASONING_IDLE_MS = 30_000
const PLANNER_FIRST_EVENT_MS = 35_000
const PLANNER_IDLE_MS = 35_000
const PLANNER_TOTAL_MS = 75_000
const MAX_TURN_TOTAL_MS = 180_000
const ZERO_USAGE = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }

/** True for one-shot planner/specialist turns whose prompts must never poison normal exploration turns. */
export function isOneShotPlannerRequest(req: Pick<Option7TurnRequest, 'asset' | 'toolNames'>): boolean {
  return req.asset.assetId === 'asset_whitebox_planner'
    || req.asset.assetId.startsWith('asset_specialist_')
    || req.toolNames.length === 0
    || (req.toolNames.length === 1 && (req.toolNames[0] === 'submit_whitebox_hypotheses' || req.toolNames[0] === 'submit_specialist_leads'))
}

/**
 * Global v9 turn safety ceiling scaled to the run window AND USD budget (`resolveV9GlobalTurnBudget`) so the budget
 * and wall-clock deadline govern the run; omitting `budgetUsd` keeps the legacy duration-only curve.
 */
export function computeV9MaxGlobalTurns(maxDurationMs?: number, budgetUsd?: number): number {
  return resolveV9GlobalTurnBudget({
    ...(maxDurationMs !== undefined ? { maxDurationMs } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd } : {}),
  }).maxTurns
}

export const OPTION7_PI_TOOLS: readonly Tool[] = [
  { name: 'http_send', description: 'Send one scoped HTTP probe as an approved principal or minted capability. Supports opaque cap:cap<N> handle substitution in path/query/headers/body and duplicateKeyEntries for JSON duplicate-key serialization. NEVER pass Cookie or Authorization in headers — the broker enforces header ownership; authenticate via principalId (persona, e.g. user-a / user-b / anon). A persona is valid ONLY on its listed origins; use principalId="anon" elsewhere. arm: "setup" | "control" marks a non-probe victim-setup / privileged-control request — REQUIRED for [SETUP_CONTROL_ONLY] personas (never a verify terminal); omit it on attacker probes.', parameters: obj({ principalId: str(), origin: str(), method: str(), path: str(), headers: opt(map(str())), query: opt(map(str())), body: opt(str()), duplicateKeyEntries: opt(arr(arr(unknown()))), capabilityId: opt(str()), arm: opt(str()) }) },
  { name: 'hmac_sign', description: 'Compute a host-side HMAC digest (sha256/sha512, hex/base64) using a vaulted signing_key capabilityId without exposing raw key material.', parameters: obj({ capabilityId: str(), message: str(), algorithm: opt(str()), encoding: opt(str()) }) },
  { name: 'race_burst', description: 'Send a synchronized concurrent HTTP burst (broker-scoped) against one target URL as an approved principal or minted capability. NEVER pass Cookie or Authorization in headers; authenticate via principalId on an origin that persona is valid for.', parameters: obj({ principalId: str(), url: str(), method: opt(str()), headers: opt(map(str())), body: opt(str()), count: opt(num()), duplicateKeyEntries: opt(arr(arr(unknown()))), capabilityId: opt(str()) }) },
  { name: 'fork_branch', description: 'Fork the current context prefix to explore a focused verification branch.', parameters: obj({ reason: str(), directive: opt(str()) }) },
  { name: 'verify_chain', description: 'Validate a candidate single-hop or multi-hop finding through the confirmation kernel. Pass terminalExchangeId (from http_send) and optional invariant/hypothesis; for direct host-transcript oracles pass oracle ("tenancy_canary" | "intra_tenant_rbac_bfla" | "capability_lattice"), mode ("read" | "write"), ownerExchangeId, and controlExchangeId. field_scope_rls / identity_binding / anti_abuse_parity need their typed exchange ids: use verify_claim.', parameters: obj({ terminalExchangeId: opt(str()), invariant: opt(str()), hypothesis: opt(str()), oracle: opt(str()), mode: opt(str()), ownerExchangeId: opt(str()), controlExchangeId: opt(str()) }) },
  { name: 'verify_corroborated', description: 'Verify a modern-SaaS corroborated finding strictly on the host via the confirmation kernel. Kinds: sca_corroborated_cve (advisoryId, packageName, liveExchangeId, negativeControlExchangeId), signed_url_upload_policy (handlerFile, handlerSymbol, liveExchangeId), or xff_ratelimit_bypass (baselineExchangeIds[>=3], spoofedExchangeId, spoofedFollowUpExchangeId, postSpoofControlExchangeId).', parameters: obj({ kind: str(), advisoryId: opt(str()), packageName: opt(str()), expectedRoutePattern: opt(str()), handlerFile: opt(str()), handlerSymbol: opt(str()), liveExchangeId: opt(str()), negativeControlExchangeId: opt(str()), baselineExchangeIds: opt(arr(str())), spoofedExchangeId: opt(str()), spoofedFollowUpExchangeId: opt(str()), postSpoofControlExchangeId: opt(str()) }) },
  { name: 'mint_canary', description: 'Mint a host canary. Default: a unique out-of-band (OOB) HTTP + DNS canary URL (host CanaryBroker) for webhook, URL-fetcher, or PDF renderer SSRF verification. purpose "victim_seed" (or "attacker_mutation") with principalId = the owning persona instead returns a tenancy canary `token` (no URL) bound to that persona in the host mint ledger.', parameters: obj({ label: opt(str()), purpose: opt(str()), origin: opt(str()), principalId: opt(str()) }) },
  { name: 'inspect_exchange', description: 'Read the FULL redacted response body of a recorded exchange (zero wire traffic). Pass jsonPath ($-rooted dot/bracket, e.g. "$.data.createNote.id" or "$[0].result.data.json.id") for one exact value, or page the raw body with offset/limit (default 4096, max 16384 chars).', parameters: obj({ exchangeId: str(), jsonPath: opt(str()), offset: opt(num()), limit: opt(num()) }) },
  { name: 'verify_claim', description: 'Point the host transcript adjudicator directly at recorded exchange ids (ex_N). oracle "tenancy_canary": probeExchangeId (+ ownerExchangeId, controlExchangeId, mode). "intra_tenant_rbac_bfla": probeExchangeId (+ privilegedControlExchangeId, beforeReadExchangeId, afterReadExchangeId, controlExchangeIds, anonExchangeIds, readbackField). "capability_lattice": probeExchangeId, capabilityUnlockBeforeExchangeId, capabilityUnlockAfterExchangeId. "field_scope_rls": canary, objectId, fieldPath, privilegedExchangeId, witnessExchangeId. "identity_binding": canary, attackerPrincipal, victimPrincipal, bindingExchangeId, selfReadExchangeId. "anti_abuse_parity": invalidBurstExchangeIds, validControlExchangeId. "flow_canary" (dialect-free cross-tenant read): canary (mint_canary victim_seed token), seedExchangeId (victim create carrying it), probeExchangeId (other-tenant read returning it), anonControlExchangeId (the probe request replayed as anon). Rejections return typed missingFacts + nextActionHint.', parameters: obj({ oracle: str(), seedExchangeId: opt(str()), anonControlExchangeId: opt(str()), probeExchangeId: opt(str()), ownerExchangeId: opt(str()), controlExchangeId: opt(str()), mode: opt(str()), privilegedControlExchangeId: opt(str()), beforeReadExchangeId: opt(str()), afterReadExchangeId: opt(str()), capabilityUnlockBeforeExchangeId: opt(str()), capabilityUnlockAfterExchangeId: opt(str()), controlExchangeIds: opt(arr(str())), anonExchangeIds: opt(arr(str())), targetTenant: opt(str()), readbackMarker: opt(str()), readbackField: opt(str()), canary: opt(str()), objectId: opt(str()), fieldPath: opt(str()), privilegedExchangeId: opt(str()), witnessExchangeId: opt(str()), attackerPrincipal: opt(str()), victimPrincipal: opt(str()), bindingExchangeId: opt(str()), selfReadExchangeId: opt(str()), victimIdentifiers: opt(arr(str())), invalidBurstExchangeIds: opt(arr(str())), validControlExchangeId: opt(str()), vulnClass: opt(str()) }) },
  { name: 'run_experiment', description: 'Execute one dialect-native multi-arm experiment on the host (fresh per-persona credentials + CSRF binding per arm), adjudicate it and replay it cleanly. oracle: "tenancy_canary" | "intra_tenant_rbac_bfla" | "capability_lattice" | "flow_canary" (needs canary; an anon_control replaying the probe is added when omitted). arms[].role: victim_setup | privileged_control | attacker_baseline | before_readback | probe | after_readback | anon_control | denied_control (at least one probe). canary: a FRESH unused mint_canary victim_seed token written by the victim_setup arm. seedExchangeId: replay a recorded victim create as the victim_setup arm (its single host canary is swapped for canary).', parameters: obj({ oracle: str(), canary: opt(str()), seedExchangeId: opt(str()), mode: opt(str()), vulnClass: opt(str()), arms: arr(obj({ role: str(), principalId: str(), method: str(), path: str(), origin: opt(str()), headers: opt(map(str())), body: opt(str()) })) }) },
  { name: 'prove_boundary', description: 'PREFERRED 1-call authz boundary proof (replaces manual canary/arm/readback choreography and submit_verify_script for bola / bfla / cross_tenant_write / secondary_fk_bola / field_scope_rls). The HOST mints fresh kovo_tc_ canaries, injects persona credentials, runs the victim create -> attacker probe -> anon control -> victim readback transcript twice (fresh entity + fresh canary on pass 2) and only then asks the confirmation kernel. victimMint creates a victim-owned entity and MUST embed {{canary}} in its body; targetOp (and optional readbackOp, default = targetOp as the victim) MUST address it via {{entityId}}. dialect: rest | graphql | trpc | rsc (rsc needs a next-action header). Never pass Cookie/Authorization headers. idField / canaryField name the id and canary keys in responses (defaults id / canary).', parameters: obj({ dialect: str(), vulnClass: str(), victimPersona: opt(str()), attackerPersona: opt(str()), anonPersona: opt(str()), origin: opt(str()), victimMint: obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) }), targetOp: obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) }), readbackOp: opt(obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) })), idField: opt(str()), canaryField: opt(str()) }) },
  { name: 'check_canary', description: 'Check the host CanaryBroker for recorded HTTP or DNS callbacks on a token previously returned by mint_canary.', parameters: obj({ token: str() }) },
  { name: 'browser_verify', description: 'Navigate an approved target URL in the host-scoped Playwright browser to verify DOM execution sentinels (stored/reflected XSS, CSRF) or off-origin redirect behavior.', parameters: obj({ url: opt(str()), origin: opt(str()), path: opt(str()), principalId: opt(str()), waitForSelector: opt(str()), expectedSentinel: opt(str()), timeoutMs: opt(num()) }) },
  { name: 'submit_verify_script', description: 'Submit a plain 5-primitive TypeScript reproducer (`export default async function (ctx) { ... }`, no imports) using only `ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast` (+ `ctx.deriveCredential`); zero claim DSL. The host HostTranscriptAdjudicator judges the host-recorded transcript fail-closed and rejects with typed `missingFacts` + `recoveryHint`.', parameters: obj({ script: str(), title: opt(str()), vulnClass: opt(str()), leadId: opt(str()), timeoutMs: opt(num()) }) },
  {
    name: 'submit_specialist_leads',
    description: 'Submit structured ExecutableLead items bound to concrete operationKeys discovered by a reasoning specialist auditor.',
    parameters: obj({
      leads: arr(obj({
        operationKey: opt(str()),
        origin: opt(str()),
        vulnClass: str(),
        targetOracle: opt(str()),
        handlerFileLine: opt(str()),
        obligationKind: opt(str()),
        missingCheck: opt(str()),
        requiredPersonas: opt(arr(str())),
        confidence: opt(num()),
        summary: opt(str()),
        // C5-P1: hunter source-to-wire hand-off (`parseWireDossier`); wireExemplar may be a string or a request-shape object.
        wireDossier: opt(obj({ handlerFileLine: opt(str()), wireExemplar: opt(unknown()), setupSteps: opt(arr(str())), suspectedOracle: opt(str()) })),
      })),
    }),
  },
  { name: 'read_source', description: 'Read up to 120 numbered lines of a white-box repository source file (repoDir-jailed) by default; maxLines widens the window up to 250 lines (12 KB); a startLine-only read extends to the end of the enclosing block. A directory path returns a cursor-paged sibling-file listing (offset / cursor from nextCursor, pageSize; default 120 per page).', parameters: obj({ path: str(), startLine: opt(num()), endLine: opt(num()), maxLines: opt(num()), offset: opt(num()), cursor: opt(str()), pageSize: opt(num()) }) },
  { name: 'grep_source', description: 'Literal case-insensitive substring search across white-box repository source files, cursor-paged: default 25 hits per page, pageSize up to 60 (maxMatches is a legacy alias); every hit stays reachable by passing the previous nextCursor as cursor (or offset). Returns { matches, nextCursor, hasMore, totalMatches }.', parameters: obj({ query: str(), pathPrefix: opt(str()), maxMatches: opt(num()), offset: opt(num()), cursor: opt(str()), pageSize: opt(num()) }) },
  { name: 'repo_bash', description: 'Run one read-only bash command in the sandboxed white-box repository at /repos (cwd is relative to /repos). Builtins: rg, grep, find, jq, awk, sed, head, tail, wc, sort, uniq, cut, tr, xargs, ls, cat, tree, pipes, loops, variables. No network, no repo writes, no python/node; output capped at 16 KiB, timeoutMs clamped to 1000-30000 (default 15000).', parameters: obj({ command: str(), cwd: opt(str()), timeoutMs: opt(num()) }) },
  { name: 'code_graph', description: 'Bounded zero-shell code-graph query over the white-box repository (repo root is host-bound; never chosen by you). action: definitions (symbol, optional language) | callers (symbol) | route_handler (routeHint, e.g. "GET /api/orders/:id") | middleware_chain (file, symbol) | stats. Returns at most 25 repo-relative rows; prefer it over repeated grep_source/repo_bash scans.', parameters: obj({ action: str(), symbol: opt(str()), language: opt(str()), routeHint: opt(str()), file: opt(str()), maxResults: opt(num()) }) },
  { name: 'read_app_files', description: 'White-box auditor follow-up: read up to 6 whole source files (app-relative paths) strictly inside the current app unit root (app-root jailed).', parameters: obj({ files: arr(str()) }) },
  {
    name: 'submit_whitebox_hypotheses',
    description: 'Submit structured multi-step defensive security verification hypotheses discovered from the packed source chunk.',
    parameters: obj({
      hypotheses: arr(obj({
        title: str(),
        assetKey: opt(str()),
        category: opt(str()),
        priority: opt(num()),
        routes: opt(arr(str())),
        steps: opt(arr(str())),
        invariant: opt(str()),
        sourceFiles: opt(arr(str())),
      })),
    }),
  },
  PROVE_HYPOTHESIS_PI_TOOL, // C11 declarative authz proof; offered only via expandOption7ToolSurface (default-OFF: KOVO_PROVE_HYPOTHESIS_V1)
  { name: 'complete', description: 'Finish the current asset or branch verification sweep.', parameters: obj({ summary: opt(str()) }) },
]

/**
 * Turn request with an explicit tool-surface mode. `expand` (default `true`) runs the authoritative
 * `expandOption7ToolSurface` (proof-host companions, `prove_hypothesis`); `expand: false` offers EXACTLY `toolNames`
 * for callers that only execute their own closed tool set (Tier-2 proof synthesis, hunters) so the model is never shown a
 * tool its caller would drop. Wrappers that spread the request (`{ ...req }`) carry the flag through unchanged.
 */
export interface Option7SurfaceTurnRequest extends Option7TurnRequest { readonly expand?: boolean }
/** Model-visible tool names for one turn: the single authoritative `expandOption7ToolSurface` (companions, `KOVO_PROVE_HYPOTHESIS_V1`, `KOVO_STATIC_TOOL_SURFACE`); `expand: false` => exactly `toolNames`. */
export function expandOption7ToolNames(toolNames: readonly string[], env: Readonly<Record<string, string | undefined>> = process.env, expand = true): string[] {
  return expand ? expandOption7ToolSurface(toolNames, env) : [...new Set(toolNames)]
}
/** Provider tool schemas offered on one turn (declared `OPTION7_PI_TOOLS` filtered by the turn surface; empty turn => none). */
export function option7ActiveTools(toolNames: readonly string[], env: Readonly<Record<string, string | undefined>> = process.env, expand = true): Tool[] {
  const allowed = new Set(expandOption7ToolNames(toolNames, env, expand))
  return OPTION7_PI_TOOLS.filter(t => allowed.has(t.name))
}

function tryJson(raw?: string): unknown {
  const t = raw?.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try { return JSON.parse(t) } catch { return undefined }
}

function clampTimeoutMs(raw: number, remainingMs: number): number {
  return Math.max(50, Math.floor(Math.min(Math.max(50, remainingMs), raw)))
}

/**
 * Resolve bounded per-turn timeouts for a v9 candidate from `resolveProviderRuntimePolicy`.
 * `hasBackup` (a fallback profile is still queued for this turn) caps the DEFAULT first-event / idle windows to
 * the fast switch windows so a silent provider fails over in seconds; the last candidate keeps the full policy
 * window. Explicit `overrides` always win.
 */
export function resolveV9TurnTimeouts(
  candidate: ResolvedModelProfile,
  remainingMs: number,
  overrides?: V9TurnTimeoutOverrides,
  opts?: { readonly isOneShotPlanner?: boolean; readonly role?: 'tactical' | 'reasoning'; readonly hasBackup?: boolean },
): { firstEventTimeoutMs: number; idleTimeoutMs: number; totalTimeoutMs: number } {
  const policy = resolveProviderRuntimePolicy(candidate, { role: opts?.role ?? 'tactical', purpose: 'worker' })
  const isPlanner = opts?.isOneShotPlanner === true
  const policyFirst = isPlanner ? PLANNER_FIRST_EVENT_MS : policy.noTokenWatchdogMs
  const policyIdle = isPlanner
    ? PLANNER_IDLE_MS
    : (policy.reasoningCapable ? policyFirst : Math.min(MAX_NON_REASONING_IDLE_MS, policyFirst))
  const baseTotal = isPlanner
    ? PLANNER_TOTAL_MS
    : Math.min(MAX_TURN_TOTAL_MS, Math.max(policyFirst * 2, 90_000))
  const fastSwitch = opts?.hasBackup === true
  const switchFirst = isPlanner ? FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS : FAILOVER_FIRST_EVENT_SWITCH_MS
  const baseFirst = fastSwitch ? Math.min(policyFirst, switchFirst) : policyFirst
  const baseIdle = fastSwitch ? Math.min(policyIdle, FAILOVER_IDLE_SWITCH_MS) : policyIdle
  const firstRaw = typeof overrides?.firstEventTimeoutMs === 'number' && overrides.firstEventTimeoutMs > 0 ? overrides.firstEventTimeoutMs : baseFirst
  const idleRaw = typeof overrides?.idleTimeoutMs === 'number' && overrides.idleTimeoutMs > 0 ? overrides.idleTimeoutMs : baseIdle
  const totalRaw = typeof overrides?.totalTimeoutMs === 'number' && overrides.totalTimeoutMs > 0 ? overrides.totalTimeoutMs : baseTotal
  const firstEventTimeoutMs = clampTimeoutMs(firstRaw, remainingMs)
  const idleTimeoutMs = clampTimeoutMs(idleRaw, remainingMs)
  const totalTimeoutMs = Math.max(firstEventTimeoutMs, idleTimeoutMs, clampTimeoutMs(totalRaw, remainingMs))
  return { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs }
}

function normalizeCallIdForApi(rawId: string, api: string): string {
  if (api === 'openai-responses') return rawId
  const sep = rawId.indexOf('|')
  return sep > 0 ? rawId.slice(0, sep) : rawId
}

/** Convert v9 context messages into pi-ai messages aligned to the active candidate's API/model. */
export function toV9PiMessages(
  messages: readonly ContextMessage[],
  model: { api: string; provider: string; id: string },
): { systemPrompt: string; piMessages: Message[] } {
  const systemPrompt = messages.find(m => m.role === 'system')?.content ?? ''
  const piMessages: Message[] = []
  const callNames = new Map<string, string>()
  const now = Date.now()
  type ApiT = Extract<Message, { role: 'assistant' }>['api']
  for (const msg of messages) {
    if (msg.role === 'system') continue
    if (msg.role === 'user') { piMessages.push({ role: 'user', content: msg.content, timestamp: now }); continue }
    if (msg.role === 'assistant') {
      const parsed = tryJson(msg.content) as { tool?: unknown; arguments?: unknown } | null
      const callId = normalizeCallIdForApi(msg.name ?? `call_${piMessages.length + 1}`, model.api)
      if (parsed && typeof parsed.tool === 'string') {
        callNames.set(callId, parsed.tool)
        const args = (parsed.arguments && typeof parsed.arguments === 'object' && !Array.isArray(parsed.arguments) ? parsed.arguments : {}) as JsonObject
        piMessages.push({ role: 'assistant', content: [{ type: 'toolCall', id: callId, name: parsed.tool, arguments: args }], api: model.api as ApiT, provider: model.provider, model: model.id, usage: ZERO_USAGE, stopReason: 'toolUse', timestamp: now })
      } else {
        piMessages.push({ role: 'assistant', content: [{ type: 'text', text: msg.content }], api: model.api as ApiT, provider: model.provider, model: model.id, usage: ZERO_USAGE, stopReason: 'stop', timestamp: now })
      }
      continue
    }
    const callId = normalizeCallIdForApi(msg.name ?? `call_${piMessages.length}`, model.api)
    piMessages.push({ role: 'toolResult', toolCallId: callId, toolName: callNames.get(callId) ?? 'http_send', content: [{ type: 'text', text: msg.content }], isError: false, timestamp: now })
  }
  return { systemPrompt, piMessages }
}

type AssistantContentPart = { type: string; name?: string; id?: string; arguments?: unknown; text?: string; thinking?: string; redacted?: boolean }

/** Map assistant content to investigator actions, carrying thinking + interleaved prose via `attachAssistantOutput`. */
export function extractActionsFromContent(content: ReadonlyArray<AssistantContentPart>): InvestigatorAction[] {
  const actions: InvestigatorAction[] = [], textParts: string[] = [], thinkingParts: string[] = []
  for (const part of content) {
    if (part.type === 'toolCall' && typeof part.name === 'string') {
      const args = (part.arguments && typeof part.arguments === 'object' && !Array.isArray(part.arguments)) ? part.arguments as Record<string, unknown> : {}
      actions.push({ ...args, tool: part.name, callId: part.id } as InvestigatorAction)
    } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
      textParts.push(part.text.trim())
    } else if (part.type === 'thinking' && part.redacted !== true && typeof part.thinking === 'string' && part.thinking.trim()) {
      thinkingParts.push(part.thinking.trim())
    }
  }
  const text = textParts.join('\n').slice(0, 32_000)
  const out = actions.length > 0 ? actions : [{ tool: 'complete', summary: text || 'investigator settled' } as InvestigatorAction]
  return attachAssistantOutput(out, { ...(thinkingParts.length > 0 ? { thinking: thinkingParts.join('\n').slice(0, 32_000) } : {}), ...(text ? { text } : {}) })
}

function toCircuitFailureKind(typed: ProviderFailureError | null): ProviderCircuitFailureKind {
  if (!typed) return 'other'
  if (typed.kind === 'stall') return 'stall_timeout'
  if (typed.kind === 'rate_limited' || typed.kind === 'quota' || typed.kind === 'auth' || typed.kind === 'server' || typed.kind === 'stream_drop' || typed.kind === 'context_overflow') {
    return typed.kind
  }
  return 'other'
}

/** One in-flight provider attempt, tracked so a sibling's stall trip can preempt it. */
interface InFlightAttempt {
  readonly controller: AbortController
  readonly startedAtMs: number
  readonly preemptible: boolean
  /** True once the stream produced any content/tool/thinking event (a live stream is never preempted). */
  live: boolean
  preempted: boolean
}

const PREEMPTED_MESSAGE = 'Preempted: a sibling turn observed this provider stall; failing over early.'

interface CandidateAttemptOutcome {
  readonly ok: boolean
  readonly terminated: boolean
  readonly actions?: readonly InvestigatorAction[]
  readonly failureKind?: ProviderCircuitFailureKind
  readonly failureMessage?: string
  readonly retryable?: boolean
  readonly status?: number | null
  readonly retryAfterMs?: number | null
  readonly hard?: boolean
  readonly profileFailureRecorded?: boolean
  readonly preempted?: boolean
  readonly elapsedMs: number
}

async function runCandidateAttempt(
  deps: V9TurnDriverDeps,
  candidate: ResolvedModelProfile,
  req: Option7SurfaceTurnRequest,
  sessionKey: string,
  remainingMs: number,
  assertTurnBudget: () => void,
  attempt: InFlightAttempt,
  hasBackup: boolean,
): Promise<CandidateAttemptOutcome> {
  const attemptStartMs = attempt.startedAtMs
  const oneShotPlanner = isOneShotPlannerRequest(req)
  const effectiveRole = req.role === 'reasoning' ? 'reasoning' : 'tactical'
  const timeouts = resolveV9TurnTimeouts(candidate, remainingMs, deps.turnTimeouts, {
    isOneShotPlanner: oneShotPlanner, role: effectiveRole, hasBackup,
  })
  const turnController = attempt.controller
  const preemptedOutcome = (elapsedMs: number): CandidateAttemptOutcome => ({
    ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: PREEMPTED_MESSAGE, retryable: true, hard: false, preempted: true, elapsedMs,
  })
  const hardGuardMs = Math.max(100, Math.min(remainingMs, timeouts.totalTimeoutMs + 500))
  const hardTimer = setTimeout(() => {
    turnController.abort(new ProviderFailureError('The v9 model turn timed out.', { kind: 'stall', emitted: false, retryable: true, hard: false, profileId: candidate.id }))
  }, hardGuardMs)
  hardTimer.unref?.()
  const attemptSignal = AbortSignal.any(req.signal ? [deps.signal, turnController.signal, req.signal] : [deps.signal, turnController.signal])
  let profileFailureRecorded = false

  try {
    const { models, model } = providerPool([candidate], 'v9-option7', providerOptionsFor(deps.run.id, effectiveRole, 'worker', {
      profile: candidate, signal: attemptSignal, secrets: deps.secrets, maxCalls: 2, maxTransportRetries: 0,
      firstEventTimeoutMs: timeouts.firstEventTimeoutMs, idleTimeoutMs: timeouts.idleTimeoutMs, totalTimeoutMs: timeouts.totalTimeoutMs,
      beforeCall: assertTurnBudget,
      onUsage: u => {
        const tokens = u.inputTokens + u.outputTokens
        deps.metrics.costUsd += u.costUsd; deps.metrics.tokens += tokens
        try { deps.storage.recordLlmSpend(deps.run.id, { usd: u.costUsd, tokens, turns: 1 }) } catch { /* ignore */ }
      },
      onProfileSuccess: id => { try { recordProfileSuccess(id, deps.storage) } catch { /* ignore */ } },
      onProfileFailure: (id, err, hard) => {
        if (oneShotPlanner && !hard) return
        profileFailureRecorded = true
        try { recordProfileFailure(id, err, hard, deps.storage) } catch { /* ignore */ }
      },
    }))
    const { systemPrompt, piMessages } = toV9PiMessages(req.messages, model)
    const activeTools = option7ActiveTools(req.toolNames, process.env, req.expand !== false)
    const stream = models.stream(model, { systemPrompt, messages: piMessages, ...(activeTools.length > 0 ? { tools: activeTools } : {}) }, { sessionId: sessionKey, signal: attemptSignal })
    for await (const ev of stream) {
      const type = (ev as { type?: unknown }).type
      if (!attempt.live && type !== 'start' && type !== 'error' && type !== 'done') attempt.live = true
    }
    const result = await stream.result()
    const elapsedMs = Date.now() - attemptStartMs
    if (result.stopReason === 'aborted') {
      if (deps.signal.aborted || Date.now() >= deps.deadlineMs) {
        if (deps.metrics.terminationReason === 'completed') deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'
        return { ok: false, terminated: true, elapsedMs }
      }
      if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs } // stage-scoped cap: never a provider failure, never a run stop
      if (attempt.preempted) return preemptedOutcome(elapsedMs)
      return { ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: 'The v9 model turn timed out.', retryable: true, hard: false, profileFailureRecorded, elapsedMs }
    }
    if (result.stopReason === 'error') {
      const rawMsg = result.errorMessage ?? 'v9 provider turn failed'
      const attached = (result as { providerFailure?: ProviderFailureError }).providerFailure
      const typed = attached ?? classifyProviderFailure(rawMsg, { profileId: candidate.id })
      return {
        ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
        retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
        status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
        profileFailureRecorded, elapsedMs,
      }
    }
    return { ok: true, terminated: false, actions: extractActionsFromContent(result.content as ReadonlyArray<AssistantContentPart>), elapsedMs }
  } catch (err) {
    const elapsedMs = Date.now() - attemptStartMs
    if (err instanceof BudgetExceededError) { deps.metrics.terminationReason = 'budget_exhausted'; return { ok: false, terminated: true, elapsedMs } }
    if (deps.signal.aborted || Date.now() >= deps.deadlineMs) { deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'; return { ok: false, terminated: true, elapsedMs } }
    if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs }
    if (attempt.preempted) return preemptedOutcome(elapsedMs)
    const typed = err instanceof ProviderFailureError ? err : classifyProviderFailure(err, { profileId: candidate.id })
    const rawMsg = err instanceof Error ? err.message : String(err)
    return {
      ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
      retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
      status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
      profileFailureRecorded, elapsedMs,
    }
  } finally {
    clearTimeout(hardTimer)
  }
}

function resolveCassetteOrigins(deps: V9TurnDriverDeps): string[] {
  const out: string[] = []
  const add = (raw: string): void => {
    try { const o = new URL(raw).origin.toLowerCase(); if (!out.includes(o)) out.push(o) } catch { /* ignore */ }
  }
  try {
    const project = (deps.storage as { project?: (id: string) => { seeds?: readonly string[] } | undefined }).project?.(deps.run.projectId)
    for (const seed of project?.seeds ?? []) add(seed)
  } catch { /* minimal mock store */ }
  const approved = new Set(deps.run.approved ?? [])
  const cands = (deps.run.candidates ?? []).filter(c => approved.size === 0 || approved.has(c.id))
  for (const origin of cands.map(c => c.origin).sort()) add(origin)
  return out
}

/** Build the resilient Option 7 turn driver with circuit-breaker failover and bounded turn timeouts. */
export function createV9TurnDriver(deps: V9TurnDriverDeps): Option7TurnDriver {
  const playbackPath = process.env[CASSETTE_PLAYBACK_ENV]?.trim() || ''
  const recordPath = !playbackPath ? (process.env[CASSETTE_RECORD_ENV]?.trim() || '') : ''
  const cassetteOrigins = (playbackPath || recordPath) ? resolveCassetteOrigins(deps) : []
  const player = playbackPath ? createCassettePlayer(playbackPath, cassetteOrigins) : null
  const recorder = recordPath ? createCassetteRecorder(recordPath, { knownOrigins: cassetteOrigins, secrets: deps.secrets }) : null
  const circuitRouter = runProviderCircuit(deps.run.id)
  const kvPrefix = createKvPrefixGuard()
  const inFlight = new Map<string, Set<InFlightAttempt>>()
  /** Abort sibling attempts still silently waiting on a profile that just tripped on a stall. */
  const preemptSilentSiblings = (profileId: string, tripAtMs: number): number => {
    let preempted = 0
    for (const sibling of inFlight.get(profileId) ?? []) {
      if (!sibling.preemptible || sibling.live || sibling.preempted || sibling.startedAtMs >= tripAtMs) continue
      sibling.preempted = true
      preempted += 1
      sibling.controller.abort(new ProviderFailureError(PREEMPTED_MESSAGE, { kind: 'stall', emitted: false, retryable: true, hard: false, profileId }))
    }
    return preempted
  }
  let lastAllCoolingEventMs = 0
  const noteAllCooling = (req: Option7TurnRequest, profileIds: readonly string[]): void => {
    const now = Date.now()
    if (now - lastAllCoolingEventMs < 30_000) return
    lastAllCoolingEventMs = now
    try {
      deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_all_open', `Option 7 v9: every provider profile is cooling down; routing ${req.asset.assetId} turn ${req.turn} to the earliest-expiring profile.`, {
        assetId: req.asset.assetId, turn: req.turn, profileIds: [...profileIds],
        cooldownRemainingMs: profileIds.map(id => circuitRouter.cooldownRemainingMs(id)),
      })
    } catch { /* telemetry is additive */ }
  }
  const turnWindowMs = deps.maxDurationMs ?? Math.max(0, deps.deadlineMs - Date.now())
  const turnBudgetUsd = deps.budgetUsd ?? Number(deps.run.budgetUsd)
  const maxGlobalTurns = computeV9MaxGlobalTurns(turnWindowMs, turnBudgetUsd)
  let logicalTurns = 0, turnCapReported = false
  // Structured truncation telemetry, emitted once: the host stop seam reads `terminationReason` to stop popping leads.
  const onTurnCap = (): readonly InvestigatorAction[] => {
    deps.metrics.terminationReason = 'budget_exhausted'
    if (!turnCapReported) {
      turnCapReported = true
      try {
        deps.storage.event(deps.run.id, 'v9.turn_budget.exhausted', `Option 7 v9 global turn ceiling reached (${maxGlobalTurns} turns).`, {
          maxTurns: maxGlobalTurns, maxDurationMs: turnWindowMs, ...(Number.isFinite(turnBudgetUsd) ? { budgetUsd: turnBudgetUsd } : {}),
        })
      } catch { /* telemetry is additive; the stop signal above is authoritative */ }
    }
    return []
  }
  // Multi-turn branches send a byte-frozen messages[0..1]; upstream prefix rewrites ride in an append-only tail delta.
  const guardKvPrefix = (req: Option7TurnRequest): Option7TurnRequest => {
    const out = kvPrefix.apply(`${req.asset.assetId}\u0000${req.branchId}`, req.turn, req.messages)
    deps.metrics.kvPrefix = kvPrefix.telemetry()
    if (out.firstDrift) {
      try {
        deps.storage.event(deps.run.id, 'v9.kv_prefix.drift_absorbed', `Option 7 v9 kept the messages[0..1] prefix frozen on ${req.asset.assetId} turn ${req.turn}; host prefix rewrites moved to a tail delta.`, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, driftedIndexes: [...out.driftedIndexes], ...deps.metrics.kvPrefix,
        })
      } catch { /* telemetry is additive */ }
    }
    return out.messages === req.messages ? req : { ...req, messages: out.messages }
  }
  const assertTurnBudget = () => {
    deps.assertRunLimit()
    if (logicalTurns > maxGlobalTurns) throw new BudgetExceededError('The v9 turn budget for this run was reached.')
  }

  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    if (deps.checkRunLimit() !== null || req.signal?.aborted) return []
    if (logicalTurns >= maxGlobalTurns) return onTurnCap()
    logicalTurns += 1
    if (player) return player.nextTurn(req)
    const oneShotPlanner = isOneShotPlannerRequest(req)
    const sendReq = oneShotPlanner ? req : guardKvPrefix(req)
    const activePool = req.role === 'reasoning' && deps.reasoningPool && deps.reasoningPool.length > 0 ? deps.reasoningPool : deps.pool
    const sessionKey = oneShotPlanner
      ? `kovo:${deps.run.id}:v9:${req.asset.assetId}:${req.branchId}`
      : `kovo:${deps.run.id}:v9:${req.asset.assetId}`
    const { ordered, allOpenFallback } = circuitRouter.orderCandidates(activePool, oneShotPlanner ? undefined : { sessionId: sessionKey })
    if (allOpenFallback && ordered.length > 1) noteAllCooling(req, ordered.map(c => c.id))
    const single = ordered.length === 1
    const plan = single ? [ordered[0]!, ordered[0]!] : [...ordered]
    const failureSummaries: string[] = []

    for (let i = 0; i < plan.length; i += 1) {
      if (deps.checkRunLimit() !== null || req.signal?.aborted) return []
      const remainingMs = deps.deadlineMs - Date.now()
      if (remainingMs <= 0) { deps.metrics.terminationReason = 'timed_out'; return [] }
      if (i > 0 && !single && !allOpenFallback) {
        // Re-route the remaining hops through the shared run circuit: a sibling may have cooled one of them
        // while this turn's previous hop was in flight. All-cooling keeps ONE earliest-expiry hop (fail-available).
        const remaining = plan.slice(i)
        const rerouted = circuitRouter.orderCandidates(remaining)
        const next = rerouted.allOpenFallback ? rerouted.ordered.slice(0, 1) : rerouted.ordered
        const skipped = remaining.filter(c => !next.includes(c))
        if (skipped.length > 0) {
          try {
            deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_skip', `Option 7 v9 skipped ${skipped.length} cooling profile(s) on ${req.asset.assetId} turn ${req.turn}.`, {
              assetId: req.asset.assetId, turn: req.turn, skippedProfileIds: skipped.map(c => c.id),
              cooldownRemainingMs: skipped.map(c => circuitRouter.cooldownRemainingMs(c.id)), allCooling: rerouted.allOpenFallback,
            })
          } catch { /* telemetry is additive */ }
        }
        plan.splice(i, plan.length - i, ...next)
        if (i >= plan.length) break
      }
      const candidate = plan[i]!
      const attempt: InFlightAttempt = { controller: new AbortController(), startedAtMs: Date.now(), preemptible: !oneShotPlanner, live: false, preempted: false }
      const siblings = inFlight.get(candidate.id) ?? new Set<InFlightAttempt>()
      inFlight.set(candidate.id, siblings.add(attempt))
      let outcome: CandidateAttemptOutcome
      try {
        const hasBackup = !single && i + 1 < plan.length
        outcome = await runCandidateAttempt(deps, candidate, sendReq, sessionKey, remainingMs, assertTurnBudget, attempt, hasBackup)
      } finally {
        siblings.delete(attempt)
        if (siblings.size === 0 && inFlight.get(candidate.id) === siblings) inFlight.delete(candidate.id)
      }
      if (outcome.terminated) return []
      if (outcome.ok && outcome.actions) {
        circuitRouter.recordSuccess(candidate.id, oneShotPlanner ? undefined : sessionKey, { startedAtMs: attempt.startedAtMs })
        if (recorder) { try { recorder.recordTurn(req, outcome.actions, 'stop') } catch { /* never disrupt live turns */ } }
        return outcome.actions
      }
      const kind = outcome.failureKind ?? 'other'
      const cleanMsg = redact(outcome.failureMessage ?? 'v9 provider turn failed', deps.secrets).slice(0, 180)
      // Only a prompt-size failure (`context_overflow`) on a large one-shot planner turn is isolated from the shared
      // circuit: stalls, rate limits, stream drops and 5xx are provider-health evidence and MUST trip the breaker.
      const isolatePlannerFailure = oneShotPlanner && kind === 'context_overflow'
      // A preempted attempt is the sibling's stall evidence, already recorded: never double-count it.
      let siblingsPreempted = 0
      if (!isolatePlannerFailure && !outcome.preempted) {
        const failureAtMs = Date.now()
        circuitRouter.recordFailure(candidate.id, {
          kind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null,
          ...(kind === 'stall_timeout' ? { isStallTimeout: true, stallDurationMs: outcome.elapsedMs } : {}),
          hard: outcome.hard ?? false,
        }, sessionKey)
        if (kind === 'stall_timeout' && circuitRouter.getProviderState(candidate.id) === 'OPEN') siblingsPreempted = preemptSilentSiblings(candidate.id, failureAtMs)
        if (!outcome.profileFailureRecorded) {
          try { recordProfileFailure(candidate.id, cleanMsg, outcome.hard ?? false, deps.storage) } catch { /* ignore */ }
        }
      }
      failureSummaries.push(`${candidate.name} [${kind}, ${outcome.elapsedMs}ms]: ${cleanMsg}`)
      const nextCandidate = plan[i + 1]
      if (ordered.length === 1 && !outcome.retryable) break
      if (nextCandidate) {
        try {
          deps.storage.event(deps.run.id, 'v9.option7.provider_failover', `Option 7 v9 failover on ${req.asset.assetId} turn ${req.turn}: ${candidate.name} (${kind}) -> ${nextCandidate.name}.`, {
            assetId: req.asset.assetId, turn: req.turn, fromProfileId: candidate.id, fromProfileName: candidate.name,
            toProfileId: nextCandidate.id, toProfileName: nextCandidate.name, failureKind: kind,
            attemptElapsedMs: outcome.elapsedMs, reason: cleanMsg,
            ...(isolatePlannerFailure ? { oneShotPlannerIsolated: true } : {}),
            ...(outcome.preempted ? { preemptedBySiblingStall: true } : {}),
            ...(siblingsPreempted > 0 ? { siblingsPreempted } : {}),
          })
        } catch { /* ignore */ }
      }
    }
    throw new Error(`v9 turn ${req.turn} (${req.asset.assetId}) failed across ${ordered.length} profile(s): ${failureSummaries.join(' | ')}`)
  }
}
