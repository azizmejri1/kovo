/**
 * C2-P3 / Council Option C Move 6a — Flash-driven Stage 0.5 World Seeder (Rail 2, defensive white-box setup).
 *
 * Deterministic World Builder (Rail 1, `domain-state-materializer.ts`) guesses REST shapes (`GET /me`, `POST /orgs/{id}/notes`).
 * tRPC superjson, GraphQL, RSC Flight, and Rails/Django form apps defeat it, leaving no real app tenant ids and no victim
 * canary objects. This rail hands the gap to the run's EXISTING turn driver (the run model, e.g. DeepSeek V4.1 Flash) for
 * one bounded `arm: 'setup'` session (<= 6 turns of <= 15s each inside the Stage 0.5 wall-clock cap, ends early on a no-progress stall) with `read_source` / `grep_source` / `http_send` / `inspect_exchange` /
 * `mint_canary(purpose: 'victim_seed')` and a structured JSON `complete` summary (`register_world_entity` claims).
 *
 * The model only DRIVES setup traffic; the host decides what counts. Every claim is re-attested fail-closed against
 * host-recorded exchanges (zero trust in model-reported values):
 *   - app tenant id: a 2xx setup response of THAT principal carries the value under a tenant-scoped key, and the request
 *     that produced it does not contain the value (no echo);
 *   - victim object: the first 2xx exchange by the token owner whose REQUEST carries a host-minted `kovo_tc_` token
 *     (registered via `mintHostTenancyCanary`, so the live egress hook binds it to the run mint ledger as `victim_seed`),
 *     an id taken from that response, and a LATER 2xx readback by the owner whose response echoes token + id while its
 *     request carries neither the token (no echo);
 *   - derived credential: the host extracts the credential from the raw mint response itself (never a model-supplied
 *     value), registers `parentPersona -> derivedCredential` in `CredentialProvenanceStore`, and binds `cap:<id>`.
 * Absent claims fall back to host auto-harvest over the same recorded exchanges (same rules), so a model that forgets
 * the JSON ceremony still yields attested state. Traffic: test principals only, approved origins only, credential headers
 * stripped (the broker injects persona auth), identical-call stall refusal, operator budget / abort honored.
 *
 * Fail-safe: the session runs inside `runProposerSandboxed({ proposer: 'world-builder' })`; a throw, timeout, empty result,
 * or `KOVO_CHAOS_FAIL_PROPOSERS=world-builder` yields a `HelperFaultEvent` plus a `precondition_unsynthesizable` diagnostic
 * and the scan continues. Model-visible bodies are secret-redacted (minted credential values masked before `redact`).
 *
 * C3-S3 world-seed cache (opt-in, default OFF): with `worldSeedCache` (or `KOVO_WORLD_SEED_CACHE_DIR` + a white-box
 * `repoDir` whose HEAD SHA resolves), the session reads the content-addressed `WorldSeedArtifact` for (app SHA, persona
 * roles, origins) and appends its non-secret SHAPE topology (tenant-id route/field per role, create/readback route per
 * entity) to the brief as hints. Hints never become evidence: every tenant id / victim object is still minted and
 * re-attested against THIS run's exchanges. A productive `seeded` session writes the refreshed topology back; a hit that
 * still degrades or yields nothing invalidates the entry (stale world). Off => the brief is byte-identical to no cache.
 */
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { withAbort } from '../boundary/transport/wire-helpers.ts'
import type { CredentialProvenanceStore, DerivedCredentialKind, DerivedCredentialTransport } from '../core/auth/credential-provenance.ts'
import { redact } from '../redact.ts'
import { WORLD_BUILDER_WALL_CLOCK_DEFAULTS, WORLD_BUILDER_WALL_CLOCK_STOP_REASON } from '../run-safety-budgets.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import { assistantTurnOf, encodeAssistantTurn } from './branch-compaction.ts'
import type { ContextMessage } from './context-fork.ts'
import type {
  CanaryDagNode, MaterializedDerivedCredential, PreconditionUnsynthesizable, WorldAppTenant,
  WorldCredentialSecret, WorldReasonCode, WorldSetupExchange, WorldSetupResponse, WorldSetupTransport,
} from './domain-state-materializer.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { extractMintedCandidates, isPlainRecord, type GridCapabilityTransport, type MintedCandidate } from './option7-helpers.ts'
import type { Option7TurnDriver } from './option7-coordinator.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import { runProposerSandboxed, type HelperFaultEvent } from './proposer-sandbox.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import { executeGrepSource, executeReadSource } from './source-tools.ts'
import { malformedToolArgsSummary } from './tools/index.ts'
import {
  invalidateWorldSeedCache, readWorldSeedCache, renderWorldSeedHints, worldSeedTopologyOf, writeWorldSeedCache, WorldSeedSecretError, type WorldSeedCacheKeyInput,
} from './world-seed-cache.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'

/**
 * Session ceiling: one clean setup session, never an open-ended exploration loop. The Stage 0.5 wall-clock cap
 * (`resolveWorldBuilderWallClockCap`, `run-safety-budgets.ts`) is the governing bound: live 10-minute runs burned 403-505s
 * on 20-turn sessions and starved matrix sweep / hunters. The session also ends as soon as it stalls
 * (`FLASH_WORLD_SEEDER_STALL_TURNS` consecutive turns with no new host-recorded evidence) or the run budget / abort stops it.
 */
export const FLASH_WORLD_SEEDER_MAX_TURNS: number = WORLD_BUILDER_WALL_CLOCK_DEFAULTS.seederMaxTurns
/** Consecutive zero-progress turns (no new setup exchange, canary mint, or fresh source read) that end the session. */
export const FLASH_WORLD_SEEDER_STALL_TURNS = 3
const FLASH_WORLD_SEEDER_TOOL_NAMES: readonly string[] = ['read_source', 'grep_source', 'http_send', 'inspect_exchange', 'mint_canary', 'complete']
const SEEDER_OP_KEY = 'stage0.5:flash_world_seeder'
const SEEDER_BRANCH_ID = 'world_seeder'
const PREVIEW_CHARS = 1_500 // model-visible preview of one setup response (inspect_exchange pages the rest)
const INSPECT_MAX_CHARS = 16_384
const ROUTE_HINT_CHARS = 3_000 // prompt-size guard on the route directory, never a work cap
const MAX_PARSE_CHARS = 256 * 1024 // OOM guard on host-private JSON parsing
const STRIPPED_HEADERS: ReadonlySet<string> = new Set(['authorization', 'cookie', 'proxy-authorization', 'host', 'content-length'])
const TENANT_KEYS: ReadonlySet<string> = new Set([
  'orgid', 'organizationid', 'organisationid', 'tenantid', 'workspaceid', 'teamid', 'environmentid', 'accountid', 'companyid',
  'orgslug', 'organizationslug', 'workspaceslug', 'teamslug', 'tenantslug',
])
const ID_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'publicid', 'externalid'])
const ID_VALUE_RE = /^[A-Za-z0-9_.:-]{2,128}$/
const GENERIC_VALUE_RE = /^(?:null|undefined|none|true|false|default|public|anon|anonymous|unknown)$/i
const ENTITY_RE = /^[A-Za-z][A-Za-z0-9_-]{0,40}$/
const JSON_PATH_STEP_RE = /\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\["([^"\]]+)"\]/g
const VERB_SEGS: ReadonlySet<string> = new Set(['create', 'add', 'new', 'insert', 'upsert', 'save', 'post'])

/** Rail-2 dependencies supplied by the run (white-box repo + the run's own turn driver). */
export interface FlashWorldSeederDeps {
  readonly turnDriver: Option7TurnDriver
  readonly repoDir?: string | null
  /** Sandbox fault sink (`HelperFaultEvent`), in addition to the world's typed diagnostics. */
  readonly onHelperFault?: (event: HelperFaultEvent) => void
  /** Wall-clock ceiling for the whole session (omit: the run budget / abort signal governs). */
  readonly timeoutMs?: number
  /** Chaos / env resolution for the sandbox (defaults to the live runtime config env). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** C3-S3 world-seed cache; `null` forces off, omitted => `KOVO_WORLD_SEED_CACHE_DIR` + `repoDir` HEAD SHA, else off. */
  readonly worldSeedCache?: { readonly dir: string; readonly appGitSha: string; readonly ttlMs?: number } | null
}
export interface FlashWorldSeederInput extends FlashWorldSeederDeps {
  readonly transport: WorldSetupTransport
  /** Run test principals (non-anon, allowlisted). Only these may send setup traffic. */
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly routes?: readonly GridRoute[]
  /** Principals Rail 1 could not attest an app tenant id for (prompt focus only; every principal stays eligible). */
  readonly missingTenantPrincipalIds?: readonly string[]
  readonly provenance?: CredentialProvenanceStore | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly onCredential?: (secret: WorldCredentialSecret) => unknown
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  /** Stage 0.5 wall-clock cap: once aborted the session stops (`stopReason: 'wall_clock_cap'`), cancelling the in-flight turn / setup send. */
  readonly capSignal?: AbortSignal
  /** Per-LLM-turn ceiling (default `WORLD_BUILDER_WALL_CLOCK_DEFAULTS.seederTurnTimeoutMs`); a timed-out turn is an empty, zero-progress turn. */
  readonly turnTimeoutMs?: number
}
export interface FlashWorldSeedResult {
  readonly status: 'seeded' | 'degraded'
  readonly turnsUsed: number
  readonly appTenants: readonly WorldAppTenant[]
  readonly canaryNodes: readonly CanaryDagNode[]
  readonly derivedCredentials: readonly MaterializedDerivedCredential[]
  readonly diagnostics: readonly PreconditionUnsynthesizable[]
  readonly setupExchanges: readonly WorldSetupExchange[]
  readonly stopReason: string | null
  readonly fault: HelperFaultEvent | null
  /** LLM turns cut off by the per-turn ceiling (absent => none). */
  readonly turnTimeouts?: number
  /** C3-S3 cache outcome (absent => never resolved, e.g. a harvest snapshot taken inside the session). */
  readonly worldSeedCache?: FlashWorldSeedCacheOutcome
}
/** Structured, secret-free world-seed cache telemetry (`reason` is a fixed code, never a path or message). */
export interface FlashWorldSeedCacheOutcome {
  readonly status: 'off' | 'hit' | 'miss' | 'error'
  readonly reason?: string
  readonly hintLines: number
  readonly write?: 'written' | 'skipped_unproductive' | 'rejected_secret' | 'failed' | 'invalidated'
}

interface SeederExchange {
  readonly exchangeId: string; readonly index: number; readonly principalId: string; readonly origin: string; readonly method: string
  readonly pathAndQuery: string; readonly requestText: string; readonly status: number
  readonly bodyText: string; readonly headers: Readonly<Record<string, string>>
}
interface TenantClaim { readonly principalId?: unknown; readonly appTenantId?: unknown; readonly field?: unknown; readonly exchangeId?: unknown }
interface ObjectClaim {
  readonly principalId?: unknown; readonly entity?: unknown; readonly id?: unknown; readonly canary?: unknown
  readonly createExchangeId?: unknown; readonly readbackExchangeId?: unknown
}
interface CredentialClaim { readonly principalId?: unknown; readonly exchangeId?: unknown }
interface WorldClaims { readonly tenants: readonly TenantClaim[]; readonly objects: readonly ObjectClaim[]; readonly credentials: readonly CredentialClaim[] }

class SeederStop extends Error {}

/** Shared Rail 1 / Rail 2 mapping of a minted capability onto `CredentialProvenanceStore` kind / transport. */
export const worldProvenanceTransport = (t: GridCapabilityTransport): DerivedCredentialTransport => (t.kind === 'signing_key' ? 'hmac_sign' : t.kind)
export const worldProvenanceKind = (c: MintedCandidate, endpoint: string): DerivedCredentialKind =>
  c.kind === 'signing_key' ? 'signing_token' : c.kind === 'api_key' ? 'api_key' : c.transport.kind === 'cookie' ? 'session_cookie' : endpoint.toLowerCase().includes('key') ? 'api_key' : 'bearer_token'

const ok2xx = (s: number): boolean => s >= 200 && s < 300
const normKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')
const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : typeof v === 'number' && Number.isFinite(v) ? String(v) : '')
const canonicalOrigin = (raw: unknown): string | null => {
  if (typeof raw !== 'string' || !raw.trim()) return null
  try { const o = new URL(raw.trim()).origin.toLowerCase(); return o.startsWith('http://') || o.startsWith('https://') ? o : null } catch { return null }
}
function parseJson(text: string): unknown { if (!text || text.length > MAX_PARSE_CHARS) return null; try { return JSON.parse(text) } catch { return null } }
const isIdValue = (v: string): boolean => ID_VALUE_RE.test(v) && !GENERIC_VALUE_RE.test(v) && !v.startsWith('kovo_tc_')
const claimArray = <T>(v: unknown): T[] => (Array.isArray(v) ? v.filter(isPlainRecord) as T[] : [])

/** Deep-walk a JSON value, yielding `[normalizedKey, scalarValue]` pairs (depth-bounded OOM guard). */
function* scalarPairs(node: unknown, depth = 0): Generator<readonly [string, string]> {
  if (depth > 12 || !node || typeof node !== 'object') return
  if (Array.isArray(node)) { for (const it of node) yield* scalarPairs(it, depth + 1); return }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const s = typeof v === 'string' || typeof v === 'number' ? str(v) : ''
    if (s) yield [normKey(k), s]
    else if (v && typeof v === 'object') yield* scalarPairs(v, depth + 1)
  }
}
/** Superjson / RSC-tolerant parse: JSON, else every JSON line of a line-delimited (Flight / NDJSON) body. */
function parseBodyValues(text: string): unknown[] {
  const one = parseJson(text)
  if (one !== null) return [one]
  return text.length > MAX_PARSE_CHARS ? [] : text.split('\n').map(line => parseJson(line.slice(line.indexOf(':') + 1).trim()) ?? parseJson(line.trim())).filter(v => v !== null)
}
function pairsOf(text: string): Array<readonly [string, string]> { return parseBodyValues(text).flatMap(v => [...scalarPairs(v)]) }

function evalJsonPath(root: unknown, path: string): { found: boolean; value?: unknown } {
  const p = path.trim()
  if (!p.startsWith('$')) return { found: false }
  let cur: unknown = root, consumed = 1
  for (const m of p.slice(1).matchAll(JSON_PATH_STEP_RE)) {
    if (m.index !== consumed - 1) return { found: false }
    consumed += m[0].length
    const key = m[1] ?? m[3], idx = m[2]
    if (idx !== undefined) { if (!Array.isArray(cur)) return { found: false }; cur = cur[Number(idx)] }
    else if (key !== undefined) { if (!isPlainRecord(cur)) return { found: false }; cur = cur[key] }
    if (cur === undefined) return { found: false }
  }
  return consumed === p.length ? { found: true, value: cur } : { found: false }
}

/** Parse the `complete` summary claims JSON (first `{` .. last `}`); unparseable => empty claims (auto-harvest still runs). */
function parseFlashWorldClaims(summary: unknown): WorldClaims | null {
  if (typeof summary !== 'string') return null
  const start = summary.indexOf('{'), end = summary.lastIndexOf('}')
  if (start < 0 || end <= start) return null
  const root = parseJson(summary.slice(start, end + 1))
  if (!isPlainRecord(root)) return null
  return { tenants: claimArray(root.tenants), objects: claimArray(root.objects), credentials: claimArray(root.credentials) }
}

function seederAsset(origins: readonly string[], principals: readonly GridPrincipal[], routes: readonly GridRoute[]): CrownJewelAsset {
  return {
    assetId: 'asset_world_seeder', category: 'world_setup', title: 'Stage 0.5 world seeding (setup-only)', origins: [...origins],
    routes: [...routes], principals: [...principals], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 0,
  }
}

function renderSystemPrompt(): string {
  return [
    'You are the Stage 0.5 World Seeder of a defensive, authorized white-box security QA harness.',
    'Goal: prepare benign test state (setup-only, never violation evidence) so later control-vs-variant probes have real targets.',
    'Every http_send you make is forced to arm "setup", sent as a run TEST persona; the broker injects that persona\'s auth — never pass',
    'Cookie/Authorization headers. Speak the app\'s NATIVE dialect (tRPC superjson, GraphQL, RSC/Server Actions, REST, Rails/Django forms).',
    'Steps:',
    '1. read_source/grep_source the identity/session handler (me/whoami/session/viewer/auth.me/currentUser) and call it as EACH persona;',
    '   note the real app tenant id (orgId/teamId/workspaceId/environmentId or slug) from the response (inspect_exchange jsonPath helps).',
    '2. Read 1-2 core entity create handlers. For each persona call mint_canary {purpose:"victim_seed", principalId} and create one object',
    '   as that persona carrying the returned kovo_tc_ token verbatim in a free-text field (name/title/description). Then read it back',
    '   as the same persona WITHOUT the token in the request (by id), so the response echoes token + id.',
    '3. If the app mints a derived credential (API key, invite/share token), mint at most one per persona via http_send.',
    `You have at most ${FLASH_WORLD_SEEDER_MAX_TURNS} turns (the session ends early after ${FLASH_WORLD_SEEDER_STALL_TURNS} turns without new evidence); batch independent calls in one turn. Finish with complete whose summary is ONLY this JSON:`,
    '{"tenants":[{"principalId":"","appTenantId":"","field":"","exchangeId":""}],',
    ' "objects":[{"principalId":"","entity":"","id":"","canary":"","createExchangeId":"","readbackExchangeId":""}],',
    ' "credentials":[{"principalId":"","exchangeId":""}]}',
    'The host re-attests every claim against its own recorded exchanges; unverifiable claims are dropped.',
  ].join('\n')
}

function renderBrief(input: FlashWorldSeederInput, origins: readonly string[], cacheHints: readonly string[] = []): string {
  const personas = input.principals.map(p => `- ${p.id} role=${p.role} runTenant=${p.tenantId} tier=${p.privilegeTier}`)
  const missing = (input.missingTenantPrincipalIds ?? []).filter(Boolean)
  const routeLines: string[] = []
  let chars = 0
  for (const r of input.routes ?? []) {
    const line = `- ${r.method.toUpperCase()} ${r.origin}${r.pathTemplate}`
    if (chars + line.length > ROUTE_HINT_CHARS) { routeLines.push('- …(more routes: use grep_source)'); break }
    routeLines.push(line); chars += line.length + 1
  }
  return [
    `Approved origins: ${origins.join(', ')}`,
    'Test personas (principalId for http_send / mint_canary):', ...personas,
    ...(missing.length ? [`Rail 1 could not attest an app tenant id for: ${missing.join(', ')}.`] : []),
    ...(input.repoDir ? [] : ['No source repository is mounted: read_source/grep_source are unavailable; rely on the route directory.']),
    ...(routeLines.length ? ['Known routes:', ...routeLines] : []),
    ...(cacheHints.length ? ['Cached world topology from a prior run of this exact app revision (hints only; the host re-attests everything):', ...cacheHints] : []),
  ].join('\n')
}

/** One bounded Flash setup session; host-recorded exchanges are the only evidence the harvest trusts. */
class FlashSeederSession {
  private readonly input: FlashWorldSeederInput
  private readonly origins: readonly string[]
  private readonly principals: ReadonlyMap<string, GridPrincipal>
  private readonly exchanges: SeederExchange[] = []
  private readonly tokens = new Map<string, string>() // kovo_tc_ token -> owner principal
  private readonly sent = new Set<string>()
  private readonly sourceReads = new Set<string>() // distinct successful source reads (stall-progress watermark)
  private readonly diags: PreconditionUnsynthesizable[] = []
  private claims: WorldClaims | null = null
  private harvested: FlashWorldSeedResult | null = null
  private mutationEpoch = 0
  private seq = 0
  turnsUsed = 0
  turnTimeouts = 0
  stopReason: string | null = null

  private readonly cacheHints: readonly string[]

  constructor(input: FlashWorldSeederInput, cacheHints: readonly string[] = []) {
    this.input = input
    this.cacheHints = cacheHints
    this.origins = [...new Set(input.allowedOrigins.map(o => canonicalOrigin(o)).filter((o): o is string => o !== null))]
    this.principals = new Map(input.principals.filter(p => p.privilegeTier !== 'anon').map(p => [p.id, p]))
  }

  private diag(kind: PreconditionUnsynthesizable['kind'], precondition: string, reasonCode: WorldReasonCode, extra: { principalId?: string; tenantId?: string; status?: number } = {}): void {
    this.diags.push({ code: 'precondition_unsynthesizable', kind, precondition, reasonCode, ...extra })
  }
  private checkStop(signal: AbortSignal): void {
    if (this.input.signal?.aborted) throw new SeederStop('aborted')
    if (this.input.capSignal?.aborted) throw new SeederStop(WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
    if (signal.aborted) throw new SeederStop('aborted')
    const stop = this.input.shouldStop?.() ?? null
    if (stop !== null) throw new SeederStop(stop)
  }

  async converse(signal: AbortSignal): Promise<void> {
    const asset = seederAsset(this.origins, [...this.principals.values()], this.input.routes ?? [])
    const messages: ContextMessage[] = [
      { role: 'system', content: renderSystemPrompt() },
      { role: 'user', content: renderBrief(this.input, this.origins, this.cacheHints) },
    ]
    let callSeq = 0, stallTurns = 0
    try {
      for (let turn = 1; turn <= FLASH_WORLD_SEEDER_MAX_TURNS; turn += 1) {
        this.checkStop(signal)
        const finalTurn = turn === FLASH_WORLD_SEEDER_MAX_TURNS || stallTurns >= FLASH_WORLD_SEEDER_STALL_TURNS - 1
        if (finalTurn) messages.push({ role: 'user', content: '[host] Final turn: call complete with the claims JSON now.' })
        const watermark = this.progressWatermark()
        const actions = await this.boundedTurn(signal, { asset, branchId: SEEDER_BRANCH_ID, turn, messages: [...messages], toolNames: FLASH_WORLD_SEEDER_TOOL_NAMES, role: 'tactical' })
        this.turnsUsed = turn
        const { calls, ...turnOut } = assistantTurnOf(actions, () => `seed_${++callSeq}`) // ONE grouped turn per model turn (C17-E2)
        if (calls.length > 0) messages.push(encodeAssistantTurn({ ...turnOut, calls }))
        let done = false
        for (const { id, tool, arguments: args } of calls) {
          if (tool === 'complete') {
            this.claims = parseFlashWorldClaims(args.summary)
            if (!this.claims) this.diag('persona', 'flash_world_seeder:complete', 'seeder_claims_unparseable')
            messages.push({ role: 'tool', name: id, content: JSON.stringify({ ok: true }) })
            done = true // `complete` is always the turn's last call (assistantTurnOf)
            continue // answered above; never re-dispatched (one tool result per call id)
          }
          messages.push({ role: 'tool', name: id, content: await this.execute(tool, args, signal) })
        }
        if (done) return
        // Stall guard: a turn that recorded no new exchange / canary / distinct source read made zero progress.
        stallTurns = this.progressWatermark() === watermark ? stallTurns + 1 : 0
        if (finalTurn) break
      }
      this.diag('persona', 'flash_world_seeder:complete', 'seeder_turns_exhausted')
    } catch (err) {
      if (!(err instanceof SeederStop)) throw err
      this.stopReason = err.message
      this.diag('persona', 'flash_world_seeder', 'run_stopped')
    }
  }

  /** Every stop source the session honors (sandbox timeout, run abort, Stage 0.5 wall-clock cap). */
  private stopSignal(signal: AbortSignal): AbortSignal {
    return AbortSignal.any([signal, ...[this.input.signal, this.input.capSignal].filter((s): s is AbortSignal => s !== undefined)])
  }
  /**
   * One LLM turn bounded by the per-turn ceiling AND every stop source: the request carries the combined signal (the live
   * driver cancels its in-flight provider call) and the host also stops awaiting it, so a driver that ignores the signal
   * can never hold the stage past its cap. Cap / run abort => `SeederStop`; a lone per-turn timeout => an empty turn.
   */
  private async boundedTurn(signal: AbortSignal, req: Parameters<Option7TurnDriver>[0]): ReturnType<Option7TurnDriver> {
    const turnSignal = AbortSignal.any([this.stopSignal(signal), AbortSignal.timeout(this.input.turnTimeoutMs ?? WORLD_BUILDER_WALL_CLOCK_DEFAULTS.seederTurnTimeoutMs)])
    try {
      return await withAbort(this.input.turnDriver({ ...req, signal: turnSignal }), turnSignal)
    } catch (err) {
      if (!turnSignal.aborted) throw err
      this.checkStop(signal)
      this.turnTimeouts += 1
      return []
    }
  }

  /** Monotonic evidence watermark: host-recorded setup exchanges + minted canaries + distinct successful source reads. */
  private progressWatermark(): number { return this.exchanges.length + this.tokens.size + this.sourceReads.size }

  private async execute(tool: string, args: Record<string, unknown>, signal: AbortSignal): Promise<string> {
    const malformed = malformedToolArgsSummary({ ...args, tool }) // C17: answered, never executed as a `{}` stand-in
    if (malformed !== undefined) return malformed
    switch (tool) {
      case 'read_source':
      case 'grep_source': {
        const repo = this.input.repoDir
        if (!repo) return JSON.stringify({ ok: false, error: 'NO_REPO', detail: 'no white-box repository is mounted for this run' })
        const out = tool === 'read_source' ? executeReadSource(repo, args) : executeGrepSource(repo, args)
        if (!out.startsWith('{"ok":false')) this.sourceReads.add(`${tool}|${JSON.stringify(args)}`)
        return out
      }
      case 'mint_canary': return this.mintCanary(args)
      case 'http_send': return await this.httpSend(args, signal)
      case 'inspect_exchange': return this.inspect(args)
      default: return JSON.stringify({ ok: false, error: 'TOOL_NOT_OFFERED', detail: `${tool.slice(0, 64)} is not offered in the world seeder session; ignored` })
    }
  }

  private mintCanary(args: Record<string, unknown>): string {
    const purpose = str(args.purpose) || 'victim_seed', principalId = str(args.principalId)
    if (purpose !== 'victim_seed') return JSON.stringify({ ok: false, error: 'PURPOSE_NOT_OFFERED', detail: 'world seeding mints victim_seed canaries only' })
    if (!this.principals.has(principalId)) return JSON.stringify({ ok: false, error: 'UNKNOWN_PRINCIPAL', detail: 'principalId must be a listed test persona' })
    const token = mintHostTenancyCanary(principalId, 'victim_seed')
    this.tokens.set(token, principalId)
    return JSON.stringify({ ok: true, purpose, principalId, token, hint: 'embed the token verbatim in a free-text field of a create sent as this principal' })
  }

  private async httpSend(args: Record<string, unknown>, signal: AbortSignal): Promise<string> {
    this.checkStop(signal)
    const principalId = str(args.principalId), origin = canonicalOrigin(args.origin), method = str(args.method).toUpperCase() || 'GET'
    if (!this.principals.has(principalId)) return JSON.stringify({ ok: false, error: 'PRINCIPAL_NOT_IN_SCOPE', detail: 'setup traffic is limited to listed test personas' })
    if (!origin || !this.origins.includes(origin)) return JSON.stringify({ ok: false, error: 'ORIGIN_NOT_APPROVED', detail: `approved origins: ${this.origins.join(', ')}` })
    const rawPath = str(args.path) || '/'
    if (!rawPath.startsWith('/') || rawPath.startsWith('//')) return JSON.stringify({ ok: false, error: 'INVALID_PATH', detail: 'path must be origin-relative and start with a single /' })
    const query = isPlainRecord(args.query) ? Object.entries(args.query).filter(([, v]) => typeof v === 'string' || typeof v === 'number') : []
    const qs = query.length ? new URLSearchParams(query.map(([k, v]) => [k, String(v)])).toString() : ''
    const pathAndQuery = qs ? `${rawPath}${rawPath.includes('?') ? '&' : '?'}${qs}` : rawPath
    const body = typeof args.body === 'string' ? args.body : args.body !== undefined && args.body !== null ? JSON.stringify(args.body) : undefined
    const headers: Record<string, string> = {}
    if (isPlainRecord(args.headers)) for (const [k, v] of Object.entries(args.headers)) if (typeof v === 'string' && !STRIPPED_HEADERS.has(k.toLowerCase())) headers[k.toLowerCase()] = v
    if (body !== undefined && !headers['content-type']) headers['content-type'] = 'application/json'
    const sig = `${principalId}|${method}|${origin}${pathAndQuery}|${body ?? ''}|${method === 'GET' ? this.mutationEpoch : ''}`
    if (this.sent.has(sig)) return JSON.stringify({ ok: false, error: 'IDENTICAL_CALL_STALL', detail: 'identical setup call already sent; change the request or move on' })
    this.sent.add(sig)
    const stop = this.stopSignal(signal)
    let res: WorldSetupResponse
    try {
      res = await withAbort(this.input.transport({ origin, method, path: pathAndQuery, headers, ...(body !== undefined ? { body } : {}), principalId, arm: 'setup' }), stop)
    } catch (err) {
      if (stop.aborted) this.checkStop(signal)
      throw err
    }
    if (method !== 'GET' && ok2xx(res.status)) this.mutationEpoch += 1
    const ex: SeederExchange = {
      exchangeId: res.exchangeId, index: this.exchanges.length, principalId, origin, method, pathAndQuery,
      requestText: `${pathAndQuery}\n${body ?? ''}`, status: res.status, bodyText: res.bodyText ?? '', headers: res.headers ?? {},
    }
    this.exchanges.push(ex)
    const visible = this.visibleBody(ex)
    return JSON.stringify({ ok: true, exchangeId: ex.exchangeId, status: ex.status, bodyChars: visible.length, bodyPreview: visible.slice(0, PREVIEW_CHARS) })
  }

  /** Model-visible body: minted credential values masked exactly, then the generic secret redactor. */
  private visibleBody(ex: SeederExchange): string {
    let text = ex.bodyText
    for (const c of extractMintedCandidates({ status: ex.status, bodyText: ex.bodyText, headers: ex.headers })) {
      if (c.value.length >= 6) text = text.split(c.value).join('[redacted:minted_credential]')
    }
    return redact(text)
  }

  private inspect(args: Record<string, unknown>): string {
    const ex = this.exchanges.find(e => e.exchangeId === str(args.exchangeId))
    if (!ex) return JSON.stringify({ ok: false, error: 'UNKNOWN_EXCHANGE', detail: 'pass an exchangeId returned by http_send in this session' })
    const visible = this.visibleBody(ex)
    const jsonPath = str(args.jsonPath)
    if (jsonPath) {
      for (const root of parseBodyValues(visible)) {
        const hit = evalJsonPath(root, jsonPath)
        if (hit.found) return JSON.stringify({ ok: true, exchangeId: ex.exchangeId, jsonPath, value: hit.value })
      }
      return JSON.stringify({ ok: false, error: 'JSON_PATH_NOT_FOUND', exchangeId: ex.exchangeId, jsonPath })
    }
    const offset = Math.max(0, Math.floor(Number(args.offset) || 0))
    const limit = Math.min(INSPECT_MAX_CHARS, Math.max(1, Math.floor(Number(args.limit) || 4096)))
    return JSON.stringify({ ok: true, exchangeId: ex.exchangeId, status: ex.status, offset, totalChars: visible.length, body: visible.slice(offset, offset + limit) })
  }

  // ---- host attestation (fail-closed; claims only pick among host-verified candidates) -------------------------------
  harvest(status: FlashWorldSeedResult['status'], fault: HelperFaultEvent | null): FlashWorldSeedResult {
    if (this.harvested) return { ...this.harvested, status, fault }
    const claims: WorldClaims = this.claims ?? { tenants: [], objects: [], credentials: [] }
    const appTenants = this.attestTenants(claims.tenants)
    const canaryNodes = this.attestObjects(claims.objects, appTenants)
    const derivedCredentials = this.attestCredentials(claims.credentials)
    const setupExchanges: WorldSetupExchange[] = this.exchanges.map(e => ({
      exchangeId: e.exchangeId, arm: 'setup', method: e.method, pathTemplate: normalizePathTemplate(e.pathAndQuery.split('?')[0] ?? '/'), principalId: e.principalId, status: e.status,
    }))
    this.harvested = { status, turnsUsed: this.turnsUsed, appTenants, canaryNodes, derivedCredentials, diagnostics: this.diags, setupExchanges, stopReason: this.stopReason, fault, ...(this.turnTimeouts > 0 ? { turnTimeouts: this.turnTimeouts } : {}) }
    return this.harvested
  }

  private ownOk(principalId: string): SeederExchange[] { return this.exchanges.filter(e => e.principalId === principalId && ok2xx(e.status)) }

  /** Tenant-key values a principal's own 2xx responses carry and its requests did not send (no echo). */
  private tenantCandidates(principalId: string): Array<{ field: string; value: string; ex: SeederExchange }> {
    const out: Array<{ field: string; value: string; ex: SeederExchange }> = []
    for (const ex of this.ownOk(principalId)) {
      for (const [k, v] of pairsOf(ex.bodyText)) if (TENANT_KEYS.has(k) && isIdValue(v) && !ex.requestText.includes(v)) out.push({ field: k, value: v, ex })
    }
    return out
  }

  private attestTenants(claims: readonly TenantClaim[]): WorldAppTenant[] {
    const out: WorldAppTenant[] = []
    for (const p of this.principals.values()) {
      const cands = this.tenantCandidates(p.id), mine = claims.filter(c => str(c.principalId) === p.id)
      let pick: { field: string; value: string; ex: SeederExchange } | undefined
      for (const c of mine) {
        const value = str(c.appTenantId), field = normKey(str(c.field)), exId = str(c.exchangeId)
        pick = cands.find(x => x.value === value && (!field || x.field === field) && (!exId || x.ex.exchangeId === exId))
        if (pick) break
        this.diag('persona', `app_tenant:${p.id}`, 'tenant_unattested', { principalId: p.id, tenantId: p.tenantId })
      }
      if (!pick && mine.length === 0) {
        const distinct = [...new Set(cands.map(x => x.value))]
        if (distinct.length === 1) pick = cands[0]
        else if (distinct.length > 1) this.diag('persona', `app_tenant:${p.id}`, 'tenant_ambiguous', { principalId: p.id, tenantId: p.tenantId })
      }
      if (pick) out.push({ principalId: p.id, tenantId: p.tenantId, appTenantId: pick.value, field: pick.field, exchangeId: pick.ex.exchangeId, source: 'flash_seeder' })
      else if (mine.length === 0) this.diag('persona', `app_tenant:${p.id}`, 'tenant_unattested', { principalId: p.id, tenantId: p.tenantId })
    }
    // Two different run tenants resolving to one app tenant id means the readback is not tenant-scoped: drop both (fail closed).
    const runTenantsByApp = new Map<string, Set<string>>()
    for (const t of out) runTenantsByApp.set(t.appTenantId, (runTenantsByApp.get(t.appTenantId) ?? new Set()).add(t.tenantId.toLowerCase()))
    return out.filter(t => {
      if ((runTenantsByApp.get(t.appTenantId)?.size ?? 0) <= 1) return true
      this.diag('persona', `app_tenant:${t.principalId}`, 'tenant_collision', { principalId: t.principalId, tenantId: t.tenantId })
      return false
    })
  }

  private idCandidates(ex: SeederExchange, token: string): string[] {
    const ids: string[] = []
    for (const [k, v] of pairsOf(ex.bodyText)) if (ID_KEYS.has(k) && isIdValue(v) && v !== token && !ex.requestText.includes(v) && !ids.includes(v)) ids.push(v)
    return ids
  }

  private attestObjects(claims: readonly ObjectClaim[], tenants: readonly WorldAppTenant[]): CanaryDagNode[] {
    const nodes: CanaryDagNode[] = []
    for (const [token, owner] of this.tokens) {
      const p = this.principals.get(owner)!, extra = { principalId: owner, tenantId: p.tenantId }
      const claim = claims.find(c => str(c.principalId) === owner && (str(c.canary).includes(token) || this.exchanges.some(e => e.exchangeId === str(c.createExchangeId) && e.requestText.includes(token))))
      const create = this.ownOk(owner).find(e => e.requestText.includes(token))
      if (!create) { this.diag('canary_dag', `seed:${owner}`, this.exchanges.some(e => e.requestText.includes(token)) ? 'create_failed' : 'no_create_route', extra); continue }
      if (claim && str(claim.createExchangeId) && str(claim.createExchangeId) !== create.exchangeId) this.diag('canary_dag', `seed:${owner}`, 'seeder_claim_unattested', extra)
      const ids = this.idCandidates(create, token), claimedId = claim ? str(claim.id) : ''
      const order = claimedId && ids.includes(claimedId) ? [claimedId, ...ids.filter(i => i !== claimedId)] : ids
      if (order.length === 0) { this.diag('canary_dag', `seed:${owner}`, 'no_resource_id', extra); continue }
      const later = this.ownOk(owner).filter(e => e.index > create.index && !e.requestText.includes(token) && e.bodyText.includes(token))
      const wantRead = claim ? str(claim.readbackExchangeId) : ''
      let id: string | undefined, read: SeederExchange | undefined
      for (const candidate of order) {
        const echoes = later.filter(e => e.bodyText.includes(candidate))
        read = echoes.find(e => e.exchangeId === wantRead) ?? echoes[0]
        if (read) { id = candidate; break }
      }
      if (!id || !read) { this.diag('canary_dag', `seed:${owner}`, 'canary_readback_failed', extra); continue }
      const entity = entityOf(claim ? str(claim.entity) : '', create.pathAndQuery)
      const nodeId = `wbf_${p.tenantId}_${entity}_${nodes.length + 1}`
      nodes.push({ nodeId, entity, parentNodeId: null, depth: 0, tenantId: p.tenantId, ownerPrincipalId: owner, resourceId: id, canary: token, tenancyCanary: token, createdExchangeId: create.exchangeId, attestExchangeId: read.exchangeId, scope: 'world_seed' })
      const appTenant = tenants.find(t => t.principalId === owner)
      this.input.personaLedger?.record({
        resourceId: id, entityKind: entity, ownerPersona: owner, tenant: p.tenantId, role: p.role, fieldName: 'id', mintSource: 'live_create',
        origin: create.origin, canaryMarker: token, sampleReadTemplate: `${read.method} ${read.pathAndQuery.split('?')[0]}`,
        sampleMutateTemplate: `${create.method} ${create.pathAndQuery.split('?')[0]}`, scope: 'world_seed',
      })
      if (!appTenant) this.diag('canary_dag', `seed:${owner}`, 'tenant_unattested', extra)
    }
    return nodes
  }

  private attestCredentials(claims: readonly CredentialClaim[]): MaterializedDerivedCredential[] {
    const out: MaterializedDerivedCredential[] = [], used = new Set<string>()
    const claimed = claims.map(c => ({ principalId: str(c.principalId), exchangeId: str(c.exchangeId) }))
    const mintOf = (ex: SeederExchange): MintedCandidate | undefined => {
      const cands = extractMintedCandidates({ status: ex.status, bodyText: ex.bodyText, headers: ex.headers })
      return cands.find(c => c.kind === 'api_key' || c.kind === 'signing_key' || c.kind === 'scoped_token') ?? cands[0]
    }
    const pool: Array<{ ex: SeederExchange; cand: MintedCandidate }> = []
    for (const c of claimed) {
      const ex = this.exchanges.find(e => e.exchangeId === c.exchangeId && e.principalId === c.principalId && ok2xx(e.status) && e.method !== 'GET')
      const cand = ex ? mintOf(ex) : undefined
      if (ex && cand) pool.push({ ex, cand })
      else this.diag('derived_credential', `claim:${c.exchangeId || 'none'}`, ex ? 'no_credential_minted' : 'seeder_claim_unattested', this.principals.has(c.principalId) ? { principalId: c.principalId } : {})
    }
    // Auto-harvest: an unclaimed mutating 2xx setup response that minted a non-session credential (API key / signing / scoped token).
    for (const ex of this.exchanges.filter(e => ok2xx(e.status) && e.method !== 'GET' && !pool.some(x => x.ex === e))) {
      const cand = mintOf(ex)
      if (cand && cand.kind !== 'session') pool.push({ ex, cand })
    }
    for (const { ex, cand } of pool) {
      if (used.has(cand.value)) continue
      used.add(cand.value)
      const p = this.principals.get(ex.principalId)!, store = this.input.provenance, endpoint = `${ex.method} ${normalizePathTemplate(ex.pathAndQuery.split('?')[0] ?? '/')}`
      if (!store) { this.diag('derived_credential', endpoint, 'provenance_rejected', { principalId: p.id, tenantId: p.tenantId }); continue }
      const kind = worldProvenanceKind(cand, endpoint), transport = worldProvenanceTransport(cand.transport)
      const headerName = cand.transport.kind === 'header' && cand.transport.headerName ? cand.transport.headerName : undefined
      let contextId: string
      try {
        contextId = store.registerDerived({
          parentPersona: p.id, parentTenant: p.tenantId, parentRole: p.role, mintedExchangeId: ex.exchangeId, mintedSeq: ++this.seq,
          kind, transport, ...(headerName ? { headerName } : {}), origin: ex.origin, allowedOrigins: [...this.origins], rawSecret: cand.value,
        }).contextId
      } catch { this.diag('derived_credential', endpoint, 'provenance_rejected', { principalId: p.id, tenantId: p.tenantId }); continue }
      const secret: WorldCredentialSecret = {
        personaId: p.id, ownerPrincipalId: p.id, tenantId: p.tenantId, contextId, value: cand.value, kind: cand.kind,
        transport: cand.transport, origin: ex.origin, mintedExchangeId: ex.exchangeId,
      }
      const capId = this.input.onCredential?.(secret), ctx = store.resolveByContextId(contextId)
      if (typeof capId === 'string' && capId.trim() && ctx) {
        try { store.registerDerived({ ...ctx, capabilityHandle: capId }) } catch { this.diag('derived_credential', `cap:${capId}`, 'provenance_rejected', { principalId: p.id, tenantId: p.tenantId }) }
      }
      out.push({
        contextId, parentPersona: p.id, tenantId: p.tenantId, kind, transport, ...(headerName ? { headerName } : {}),
        endpoint, mintedExchangeId: ex.exchangeId, valueDigest: store.resolveByContextId(contextId)?.valueDigest ?? '', attestation: 'mint_only',
      })
    }
    return out
  }
}

/** Entity label: the model's claim when well-formed, else the create path's procedure noun (`note.create` -> `note`). */
function entityOf(claimed: string, pathAndQuery: string): string {
  if (ENTITY_RE.test(claimed)) return claimed.toLowerCase()
  const segs = (pathAndQuery.split('?')[0] ?? '').split('/').filter(Boolean)
  const last = (segs[segs.length - 1] ?? '').toLowerCase()
  if (!last || last === 'graphql') return 'object'
  const parts = last.split('.').filter(Boolean)
  const noun = parts.length > 1 && VERB_SEGS.has(parts[parts.length - 1]!) ? parts[parts.length - 2]! : parts[0] ?? last
  return ENTITY_RE.test(noun) ? noun : 'object'
}

/**
 * Run the Flash World Seeder (Rail 2). Never throws (except a misconfigured chaos switch, fail-fast dev/test only):
 * any throw / timeout / empty session / chaos fault returns `status: 'degraded'` with a `HelperFaultEvent` and a typed
 * `precondition_unsynthesizable` diagnostic, plus whatever the host could still attest from exchanges already recorded.
 */
export async function runFlashWorldSeeder(input: FlashWorldSeederInput): Promise<FlashWorldSeedResult> {
  const cache = await openWorldSeedCache(input)
  const result = await runFlashSeederSession(input, cache.hints)
  return { ...result, worldSeedCache: await settleWorldSeedCache(input, cache, result) }
}

async function runFlashSeederSession(input: FlashWorldSeederInput, cacheHints: readonly string[]): Promise<FlashWorldSeedResult> {
  const session = new FlashSeederSession(input, cacheHints)
  const sandboxed = await runProposerSandboxed<FlashWorldSeedResult>({
    proposer: 'world-builder', opKey: SEEDER_OP_KEY, stage: 'flash_world_seed',
    fn: async signal => { await session.converse(signal); return session.harvest('seeded', null) },
    isEmpty: r => r.appTenants.length + r.canaryNodes.length + r.derivedCredentials.length === 0 && r.stopReason === null,
    onHelperFault: event => input.onHelperFault?.(event),
    ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
    ...(input.env ? { env: input.env } : {}),
  })
  if (sandboxed.ok) return sandboxed.value
  const partial = sandboxed.value ?? session.harvest('degraded', sandboxed.fault)
  const diagnostics: PreconditionUnsynthesizable[] = [
    ...partial.diagnostics,
    { code: 'precondition_unsynthesizable', kind: 'persona', precondition: `flash_world_seeder:${sandboxed.fault.reasonCode}`, reasonCode: 'seeder_fault' },
  ]
  // Sandbox backstop fired after the cap (a body that ignored the cap signal): still a structured wall-clock stop.
  const stopReason = partial.stopReason ?? (input.capSignal?.aborted ? WORLD_BUILDER_WALL_CLOCK_STOP_REASON : null)
  return { ...partial, status: 'degraded', diagnostics, fault: sandboxed.fault, stopReason }
}

// ---- C3-S3 world-seed cache seam (opt-in; every failure degrades to a structured outcome, never blocks the scan) -----

const WORLD_SEED_CACHE_DIR_ENV = 'KOVO_WORLD_SEED_CACHE_DIR'
const GIT_SHA_TIMEOUT_MS = 5_000
const execFileAsync = promisify(execFile)

interface OpenedWorldSeedCache {
  readonly dir: string | null; readonly key: WorldSeedCacheKeyInput | null; readonly ttlMs?: number
  readonly hints: readonly string[]; readonly outcome: FlashWorldSeedCacheOutcome
}

/** White-box app revision: `git rev-parse HEAD` in `repoDir` (read-only; `null` when not a git checkout). */
async function repoHeadSha(repoDir: string): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', ['-c', `safe.directory=${repoDir}`, '-C', repoDir, 'rev-parse', 'HEAD'], { timeout: GIT_SHA_TIMEOUT_MS, encoding: 'utf8' })
    const sha = stdout.trim().toLowerCase()
    return /^[0-9a-f]{40,64}$/.test(sha) ? sha : null
  } catch (err) {
    if (err instanceof Error) return null // not a git checkout / git missing / timeout: cache stays off with a typed reason
    throw err
  }
}

async function openWorldSeedCache(input: FlashWorldSeederInput): Promise<OpenedWorldSeedCache> {
  const off = (reason: string): OpenedWorldSeedCache => ({ dir: null, key: null, hints: [], outcome: { status: 'off', reason, hintLines: 0 } })
  if (input.worldSeedCache === null) return off('disabled')
  const envDir = (input.env ?? runtimeConfigEnv())[WORLD_SEED_CACHE_DIR_ENV]?.trim() ?? ''
  const dir = input.worldSeedCache?.dir ?? envDir
  if (!dir) return off('not_configured')
  const appGitSha = input.worldSeedCache?.appGitSha ?? (input.repoDir ? await repoHeadSha(input.repoDir) : null)
  if (!appGitSha) return off('no_app_git_sha')
  const origins = [...new Set(input.allowedOrigins.map(o => canonicalOrigin(o)).filter((o): o is string => o !== null))].sort()
  const roles = input.principals.filter(p => p.privilegeTier !== 'anon').map(p => p.role)
  if (origins.length === 0 || roles.length === 0) return off('no_world_identity')
  const key: WorldSeedCacheKeyInput = { appGitSha, personaRoles: roles, origin: origins[0]! }
  const ttl = input.worldSeedCache?.ttlMs !== undefined ? { ttlMs: input.worldSeedCache.ttlMs } : {}
  try {
    const read = await readWorldSeedCache(dir, key)
    if (read.status === 'miss') return { dir, key, ...ttl, hints: [], outcome: { status: 'miss', reason: read.reason, hintLines: 0 } }
    const hints = renderWorldSeedHints(read.artifact.world, origins)
    return { dir, key, ...ttl, hints, outcome: { status: 'hit', ...(hints.length ? {} : { reason: 'origin_set_mismatch' }), hintLines: hints.length } }
  } catch (err) {
    if (!(err instanceof Error)) throw err
    return { ...off('read_failed'), outcome: { status: 'error', reason: 'read_failed', hintLines: 0 } }
  }
}

/** Write back a productive seed; invalidate a hit whose hints did not lead to a productive session (stale world). */
async function settleWorldSeedCache(input: FlashWorldSeederInput, cache: OpenedWorldSeedCache, r: FlashWorldSeedResult): Promise<FlashWorldSeedCacheOutcome> {
  if (!cache.dir || !cache.key) return cache.outcome
  const topology = r.status === 'seeded' ? worldSeedTopologyOf({
    origins: input.allowedOrigins.map(o => canonicalOrigin(o)).filter((o): o is string => o !== null), principals: input.principals,
    setupExchanges: r.setupExchanges, appTenants: r.appTenants, canaryNodes: r.canaryNodes,
  }) : null
  try {
    if (topology) {
      await writeWorldSeedCache(cache.dir, { ...cache.key, world: topology }, cache.ttlMs !== undefined ? { ttlMs: cache.ttlMs } : {})
      return { ...cache.outcome, write: 'written' }
    }
    if (cache.outcome.status === 'hit') { await invalidateWorldSeedCache(cache.dir, cache.key); return { ...cache.outcome, write: 'invalidated' } }
    return { ...cache.outcome, write: 'skipped_unproductive' }
  } catch (err) {
    if (err instanceof WorldSeedSecretError) return { ...cache.outcome, write: 'rejected_secret' }
    if (!(err instanceof Error)) throw err
    return { ...cache.outcome, write: 'failed' }
  }
}

/** Mutable runtime persona grant view (`ResolvedPersona` on the live broker grant) whose `tenantRef` feeds the adjudicators' fact log. */
export interface AppTenantPersonaGrant { tenantRef?: string | null }
export interface AppTenantBackfillResult {
  /** `principalId -> tenantRef` written onto a grant that had none (never overwrites a configured / verified tenantRef). */
  readonly backfilled: ReadonlyMap<string, string>
  /** Principals left untouched, with a typed reason (fail-closed). */
  readonly skipped: ReadonlyArray<{ readonly principalId: string; readonly reason: 'no_grant' | 'already_set' | 'unmapped_configured_tenant' | 'ambiguous_configured_tenant' }>
}
const UNRESOLVED_TENANT = 'unresolved'
const ref = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim() : '')

/**
 * C3-P1 S1: structurally backfill host-attested Stage 0.5 app tenants (`WorldAppTenant`, Rail 1 readback or Rail 2 Flash
 * seeder) into runtime persona grants whose `tenantRef` is missing, so the transcript adjudicators' fact log carries an
 * actor tenant (`flow_canary` / `tenancy_canary` no longer reject `tenant_missing` on attested personas).
 *
 * Fail-closed tenant namespace: a configured `tenantRef` is never overwritten. When another persona with a configured
 * `tenantRef` attested the SAME app tenant, that configured ref is reused (one tenant, one label). A fresh app tenant id is
 * written only when every configured-tenant persona also has an attested app tenant (so "different label" provably means
 * "different app tenant"); otherwise the persona is skipped — a backfilled id must never fake a cross-tenant split.
 * Matching `GridPrincipal.tenantId` values that are still `unresolved` / empty adopt the same ref.
 */
export function backfillAttestedAppTenants(
  appTenants: readonly WorldAppTenant[],
  grants: ReadonlyMap<string, AppTenantPersonaGrant> | null | undefined,
  principals: readonly GridPrincipal[] = [],
): AppTenantBackfillResult {
  const backfilled = new Map<string, string>(), skipped: Array<AppTenantBackfillResult['skipped'][number]> = []
  if (!grants || appTenants.length === 0) return { backfilled, skipped }
  const appOf = new Map<string, string>()
  for (const t of appTenants) if (!appOf.has(t.principalId)) appOf.set(t.principalId, t.appTenantId)
  const configuredByApp = new Map<string, Set<string>>(), configuredLabels = new Set<string>()
  let unmappedConfigured = false
  for (const [handle, grant] of grants) {
    const configured = ref(grant.tenantRef)
    if (!configured) continue
    configuredLabels.add(configured.toLowerCase())
    const app = appOf.get(handle)
    if (app === undefined) { unmappedConfigured = true; continue }
    configuredByApp.set(app, (configuredByApp.get(app) ?? new Set()).add(configured))
  }
  for (const [principalId, appTenantId] of appOf) {
    const grant = grants.get(principalId)
    if (!grant) { skipped.push({ principalId, reason: 'no_grant' }); continue }
    if (ref(grant.tenantRef)) { skipped.push({ principalId, reason: 'already_set' }); continue }
    const configured = configuredByApp.get(appTenantId)
    if (configured && configured.size > 1) { skipped.push({ principalId, reason: 'ambiguous_configured_tenant' }); continue }
    // A raw app id that happens to equal some configured label of ANOTHER app tenant is ambiguous: skip (fail closed).
    if (!configured && configuredLabels.has(appTenantId.toLowerCase())) { skipped.push({ principalId, reason: 'ambiguous_configured_tenant' }); continue }
    const next = configured ? [...configured][0]! : unmappedConfigured ? null : appTenantId
    if (next === null) { skipped.push({ principalId, reason: 'unmapped_configured_tenant' }); continue }
    grant.tenantRef = next
    backfilled.set(principalId, next)
  }
  for (const p of principals) {
    const next = backfilled.get(p.id)
    if (next && (!ref(p.tenantId) || ref(p.tenantId).toLowerCase() === UNRESOLVED_TENANT)) p.tenantId = next
  }
  return { backfilled, skipped }
}
