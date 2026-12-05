/**
 * Council 15 C15-1A — THE single declarative Option 7 tool registry.
 *
 * Every investigator / hunter / one-shot tool is declared exactly ONCE here: its provider schema (`name`,
 * `description`, `parameters`), what it does (`kind`: probe | read | verdict | control), which sessions are offered it
 * (`audiences`, plus the investigator run capability it needs: `gate`), its byte-stable operating rule (`promptRule`)
 * and its `Option7ToolMixCounts` slot (`counterKey`). Everything else is derived from this one table:
 *
 *   - `OPTION7_PI_TOOLS` (`live-turn-driver.ts`) lists these schema consts (a static array the seam guard reviews);
 *   - `VERDICT_TOOLS`: THE verdict-bearing set (coordinator accounting, VerdictGate, hunters, branch compaction);
 *   - investigator / hunter tool surfaces (`investigatorToolNames`, `toolNamesFor`);
 *   - `Option7ToolMixCounts` + its initializer, the typed `InvestigatorAction` union (inferred from the schemas) and
 *     the structured `ToolOutcome` verdict of a JSON tool summary (never substring sniffing).
 */
import type { Tool } from '@earendil-works/pi-ai'
import { arr, map, num, obj, opt, str, unknown, type Static } from '@earendil-works/pi-schema'
import type { NonProbeArm } from '../option7-coordinator.ts'
import { PROVE_HYPOTHESIS_PI_TOOL } from '../option7-prove-hypothesis.ts'

export const HTTP_SEND_TOOL = {
  name: 'http_send' as const,
  description:
    'Send one scoped HTTP probe as an approved principal or minted capability. Supports opaque cap:cap<N> handle substitution in path/query/headers/body and duplicateKeyEntries for JSON duplicate-key serialization. NEVER pass Cookie or Authorization in headers — the broker ' +
    'enforces header ownership; authenticate via principalId (persona, e.g. user-a / user-b / anon). A persona is valid ONLY on its listed origins; use principalId="anon" elsewhere. arm: "setup" | "control" marks a non-probe victim-setup / privileged-control request — ' +
    'REQUIRED for [SETUP_CONTROL_ONLY] personas (never a verify terminal); omit it on attacker probes.',
  parameters: obj({
    principalId: str(),
    origin: str(),
    method: str(),
    path: str(),
    headers: opt(map(str())),
    query: opt(map(str())),
    body: opt(str()),
    duplicateKeyEntries: opt(arr(arr(unknown()))),
    capabilityId: opt(str()),
    arm: opt(str()),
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
export const FORK_BRANCH_TOOL = {
  name: 'fork_branch' as const,
  description: 'Fork the current context prefix to explore a focused verification branch.',
  parameters: obj({ reason: str(), directive: opt(str()) }),
} satisfies Tool
export const VERIFY_CHAIN_TOOL = {
  name: 'verify_chain' as const,
  description:
    'Validate a candidate single-hop or multi-hop finding through the confirmation kernel. Pass terminalExchangeId (from http_send) and optional invariant/hypothesis; for direct host-transcript oracles pass oracle ("tenancy_canary" | "intra_tenant_rbac_bfla" | ' +
    '"capability_lattice"), mode ("read" | "write"), ownerExchangeId, and controlExchangeId. field_scope_rls / identity_binding / anti_abuse_parity need their typed exchange ids: use verify_claim.',
  parameters: obj({
    terminalExchangeId: opt(str()),
    invariant: opt(str()),
    hypothesis: opt(str()),
    oracle: opt(str()),
    mode: opt(str()),
    ownerExchangeId: opt(str()),
    controlExchangeId: opt(str()),
  }),
} satisfies Tool
export const VERIFY_CORROBORATED_TOOL = {
  name: 'verify_corroborated' as const,
  description:
    'Verify a modern-SaaS corroborated finding strictly on the host via the confirmation kernel. Kinds: sca_corroborated_cve (advisoryId, packageName, liveExchangeId, negativeControlExchangeId), signed_url_upload_policy (handlerFile, handlerSymbol, liveExchangeId), or ' +
    'xff_ratelimit_bypass (baselineExchangeIds[>=3], spoofedExchangeId, spoofedFollowUpExchangeId, postSpoofControlExchangeId).',
  parameters: obj({
    kind: str(),
    advisoryId: opt(str()),
    packageName: opt(str()),
    expectedRoutePattern: opt(str()),
    handlerFile: opt(str()),
    handlerSymbol: opt(str()),
    liveExchangeId: opt(str()),
    negativeControlExchangeId: opt(str()),
    baselineExchangeIds: opt(arr(str())),
    spoofedExchangeId: opt(str()),
    spoofedFollowUpExchangeId: opt(str()),
    postSpoofControlExchangeId: opt(str()),
  }),
} satisfies Tool
export const MINT_CANARY_TOOL = {
  name: 'mint_canary' as const,
  description:
    'Mint a host canary. Default: a unique out-of-band (OOB) HTTP + DNS canary URL (host CanaryBroker) for webhook, URL-fetcher, or PDF renderer SSRF verification. purpose "victim_seed" (or "attacker_mutation") with principalId = the owning persona instead returns a tenancy ' +
    'canary `token` (no URL) bound to that persona in the host mint ledger.',
  parameters: obj({
    label: opt(str()),
    purpose: opt(str()),
    origin: opt(str()),
    principalId: opt(str()),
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
export const VERIFY_CLAIM_TOOL = {
  name: 'verify_claim' as const,
  description:
    'Point the host transcript adjudicator directly at recorded exchange ids (ex_N). oracle "tenancy_canary": probeExchangeId (+ ownerExchangeId, controlExchangeId, mode). "intra_tenant_rbac_bfla": probeExchangeId (+ privilegedControlExchangeId, beforeReadExchangeId, ' +
    'afterReadExchangeId, controlExchangeIds, anonExchangeIds, readbackField). "capability_lattice": probeExchangeId, capabilityUnlockBeforeExchangeId, capabilityUnlockAfterExchangeId. "field_scope_rls": canary, objectId, fieldPath, privilegedExchangeId, witnessExchangeId. ' +
    '"identity_binding": canary, attackerPrincipal, victimPrincipal, bindingExchangeId, selfReadExchangeId. "anti_abuse_parity": invalidBurstExchangeIds, validControlExchangeId. "flow_canary" (dialect-free cross-tenant read): canary (mint_canary victim_seed token), ' +
    'seedExchangeId (victim create carrying it), probeExchangeId (other-tenant read returning it), anonControlExchangeId (the probe request replayed as anon). Rejections return typed missingFacts + nextActionHint.',
  parameters: obj({
    oracle: str(),
    seedExchangeId: opt(str()),
    anonControlExchangeId: opt(str()),
    probeExchangeId: opt(str()),
    ownerExchangeId: opt(str()),
    controlExchangeId: opt(str()),
    mode: opt(str()),
    privilegedControlExchangeId: opt(str()),
    beforeReadExchangeId: opt(str()),
    afterReadExchangeId: opt(str()),
    capabilityUnlockBeforeExchangeId: opt(str()),
    capabilityUnlockAfterExchangeId: opt(str()),
    controlExchangeIds: opt(arr(str())),
    anonExchangeIds: opt(arr(str())),
    targetTenant: opt(str()),
    readbackMarker: opt(str()),
    readbackField: opt(str()),
    canary: opt(str()),
    objectId: opt(str()),
    fieldPath: opt(str()),
    privilegedExchangeId: opt(str()),
    witnessExchangeId: opt(str()),
    attackerPrincipal: opt(str()),
    victimPrincipal: opt(str()),
    bindingExchangeId: opt(str()),
    selfReadExchangeId: opt(str()),
    victimIdentifiers: opt(arr(str())),
    invalidBurstExchangeIds: opt(arr(str())),
    validControlExchangeId: opt(str()),
    vulnClass: opt(str()),
  }),
} satisfies Tool
export const RUN_EXPERIMENT_TOOL = {
  name: 'run_experiment' as const,
  description:
    'Execute one dialect-native multi-arm experiment on the host (fresh per-persona credentials + CSRF binding per arm), adjudicate it and replay it cleanly. oracle: "tenancy_canary" | "intra_tenant_rbac_bfla" | "capability_lattice" | "flow_canary" (needs canary; an ' +
    'anon_control replaying the probe is added when omitted). arms[].role: victim_setup | privileged_control | attacker_baseline | before_readback | probe | after_readback | anon_control | denied_control (at least one probe). canary: a FRESH unused mint_canary victim_seed ' +
    'token written by the victim_setup arm. seedExchangeId: replay a recorded victim create as the victim_setup arm (its single host canary is swapped for canary).',
  parameters: obj({
    oracle: str(),
    canary: opt(str()),
    seedExchangeId: opt(str()),
    mode: opt(str()),
    vulnClass: opt(str()),
    arms: arr(
      obj({
        role: str(),
        principalId: str(),
        method: str(),
        path: str(),
        origin: opt(str()),
        headers: opt(map(str())),
        body: opt(str()),
      }),
    ),
  }),
} satisfies Tool
export const PROVE_BOUNDARY_TOOL = {
  name: 'prove_boundary' as const,
  description:
    'PREFERRED 1-call authz boundary proof (replaces manual canary/arm/readback choreography and submit_verify_script for bola / bfla / cross_tenant_write / secondary_fk_bola / field_scope_rls). The HOST mints fresh kovo_tc_ canaries, injects persona credentials, runs the ' +
    'victim create -> attacker probe -> anon control -> victim readback transcript twice (fresh entity + fresh canary on pass 2) and only then asks the confirmation kernel. victimMint creates a victim-owned entity and MUST embed {{canary}} in its body; targetOp (and ' +
    'optional readbackOp, default = targetOp as the victim) MUST address it via {{entityId}}. dialect: rest | graphql | trpc | rsc (rsc needs a next-action header). Never pass Cookie/Authorization headers. idField / canaryField name the id and canary keys in responses ' +
    '(defaults id / canary).',
  parameters: obj({
    dialect: str(),
    vulnClass: str(),
    victimPersona: opt(str()),
    attackerPersona: opt(str()),
    anonPersona: opt(str()),
    origin: opt(str()),
    victimMint: obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) }),
    targetOp: obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) }),
    readbackOp: opt(
      obj({ method: str(), path: str(), headers: opt(map(str())), body: opt(str()) }),
    ),
    idField: opt(str()),
    canaryField: opt(str()),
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
export const SUBMIT_VERIFY_SCRIPT_TOOL = {
  name: 'submit_verify_script' as const,
  description:
    'Submit a plain 5-primitive TypeScript reproducer (`export default async function (ctx) { ... }`, no imports) using only `ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast` (+ `ctx.deriveCredential`); zero claim DSL. The host HostTranscriptAdjudicator judges ' +
    'the host-recorded transcript fail-closed and rejects with typed `missingFacts` + `recoveryHint`.',
  parameters: obj({
    script: str(),
    title: opt(str()),
    vulnClass: opt(str()),
    leadId: opt(str()),
    timeoutMs: opt(num()),
  }),
} satisfies Tool
export const SUBMIT_SPECIALIST_LEADS_TOOL = {
  name: 'submit_specialist_leads' as const,
  description:
    'Submit structured ExecutableLead items bound to concrete operationKeys discovered by a reasoning specialist auditor.',
  parameters: obj({
    leads: arr(
      obj({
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
        wireDossier: opt(
          obj({
            handlerFileLine: opt(str()),
            wireExemplar: opt(unknown()),
            setupSteps: opt(arr(str())),
            suspectedOracle: opt(str()),
          }),
        ),
      }),
    ),
  }),
} satisfies Tool
export const READ_SOURCE_TOOL = {
  name: 'read_source' as const,
  description:
    'Read up to 120 numbered lines of a white-box repository source file (repoDir-jailed) by default; maxLines widens the window up to 250 lines (12 KB); a startLine-only read extends to the end of the enclosing block. A directory path returns a cursor-paged sibling-file ' +
    'listing (offset / cursor from nextCursor, pageSize; default 120 per page).',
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
    'Literal case-insensitive substring search across white-box repository source files, cursor-paged: default 25 hits per page, pageSize up to 60 (maxMatches is a legacy alias); every hit stays reachable by passing the previous nextCursor as cursor (or offset). Returns { ' +
    'matches, nextCursor, hasMore, totalMatches }.',
  parameters: obj({
    query: str(),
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
    'Run one read-only bash command in the sandboxed white-box repository at /repos (cwd is relative to /repos). Builtins: rg, grep, find, jq, awk, sed, head, tail, wc, sort, uniq, cut, tr, xargs, ls, cat, tree, pipes, loops, variables. No network, no repo writes, no ' +
    'python/node; output capped at 16 KiB, timeoutMs clamped to 1000-30000 (default 15000).',
  parameters: obj({ command: str(), cwd: opt(str()), timeoutMs: opt(num()) }),
} satisfies Tool
export const CODE_GRAPH_TOOL = {
  name: 'code_graph' as const,
  description:
    'Bounded zero-shell code-graph query over the white-box repository (repo root is host-bound; never chosen by you). action: definitions (symbol, optional language) | callers (symbol) | route_handler (routeHint, e.g. "GET /api/orders/:id") | middleware_chain (file, ' +
    'symbol) | stats. Returns at most 25 repo-relative rows; prefer it over repeated grep_source/repo_bash scans.',
  parameters: obj({
    action: str(),
    symbol: opt(str()),
    language: opt(str()),
    routeHint: opt(str()),
    file: opt(str()),
    maxResults: opt(num()),
  }),
} satisfies Tool
export const READ_APP_FILES_TOOL = {
  name: 'read_app_files' as const,
  description:
    'White-box auditor follow-up: read up to 6 whole source files (app-relative paths) strictly inside the current app unit root (app-root jailed).',
  parameters: obj({ files: arr(str()) }),
} satisfies Tool
export const SUBMIT_WHITEBOX_HYPOTHESES_TOOL = {
  name: 'submit_whitebox_hypotheses' as const,
  description:
    'Submit structured multi-step defensive security verification hypotheses discovered from the packed source chunk.',
  parameters: obj({
    hypotheses: arr(
      obj({
        title: str(),
        assetKey: opt(str()),
        category: opt(str()),
        priority: opt(num()),
        routes: opt(arr(str())),
        steps: opt(arr(str())),
        invariant: opt(str()),
        sourceFiles: opt(arr(str())),
      }),
    ),
  }),
} satisfies Tool
// SKIP PROVE_HYPOTHESIS_PI_TOOL
export const COMPLETE_TOOL = {
  name: 'complete' as const,
  description: 'Finish the current asset or branch verification sweep.',
  parameters: obj({ summary: opt(str()) }),
} satisfies Tool

// ---- Byte-stable operating rules (rendered by `prompt-views.ts` via `toolPromptRules`) ----
const INSPECT_EXCHANGE_RULE =
  '- Truncated preview (bodyTruncated): inspect_exchange({"exchangeId":"ex_N","jsonPath":"$.data.createNote.id"}) reads the full redacted body (exact path, or offset/limit pages); never guess ids.'
const VERIFY_CLAIM_RULE =
  '- verify_claim({"oracle":"...", <ex_N ids per tool schema>}) adjudicates recorded exchanges directly: tenancy_canary | intra_tenant_rbac_bfla | capability_lattice | field_scope_rls | identity_binding | anti_abuse_parity | flow_canary. On reject, ' +
  'record the named missingFacts exchange and retry.'
const RUN_EXPERIMENT_RULE =
  '- mint_canary({"purpose":"victim_seed","principalId":"<victim>"}) returns a tenancy token: write it into ONE resource created by that persona (fresh token per attempt). run_experiment({"oracle":"...","canary":"...","arms":[...]}) runs victim_setup / ' +
  'probe / control arms on the host with fresh credentials + CSRF and replays cleanly; submit_verify_script({"script":"..."}) remains for ctx.http / ctx.browser / ctx.canary / ctx.race / ctx.oast reproducers.'

/** What a tool does: host action on the wire (`probe`), zero-wire inspection (`read`), kernel-adjudicated proof (`verdict`), session flow / hand-off (`control`). */
type ToolKind = 'probe' | 'read' | 'verdict' | 'control'
/** Session families offered a tool (investigator base surface, hunter source / live / control hands, one-shot submit turns, white-box auditor follow-ups). */
type ToolAudience =
  | 'investigator'
  | 'hunter_source'
  | 'hunter_live'
  | 'hunter_control'
  | 'one_shot'
  | 'auditor'
/** `Option7ToolMixCounts` slot: `core` (always reported), `eager` (zero-initialised, optional in the type), `lazy` (counted on first use). */
type CounterKey = 'core' | 'eager' | 'lazy'
/** Investigator run capability a tool needs beyond the base surface. */
type ToolGate = 'source' | 'repo_bash' | 'oracle_host' | 'code_graph'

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

const INV_LIVE: readonly ToolAudience[] = ['investigator', 'hunter_live']
const INV_SOURCE: readonly ToolAudience[] = ['investigator', 'hunter_source']
const LIVE: readonly ToolAudience[] = ['hunter_live']

/** THE registry. Order is load-bearing: every derived surface lists tools in this order. */
const TOOL_SPECS = [
  def(HTTP_SEND_TOOL, 'probe', INV_LIVE, 'core'),
  def(HMAC_SIGN_TOOL, 'probe', ['investigator'], 'core'),
  def(RACE_BURST_TOOL, 'probe', INV_LIVE, 'core'),
  def(FORK_BRANCH_TOOL, 'control', ['investigator'], 'core'),
  def(VERIFY_CHAIN_TOOL, 'verdict', INV_LIVE, 'core'),
  def(VERIFY_CORROBORATED_TOOL, 'verdict', ['investigator'], 'eager'),
  def(SUBMIT_SPECIALIST_LEADS_TOOL, 'control', ['hunter_control', 'one_shot'], null),
  def(COMPLETE_TOOL, 'control', ['investigator', 'hunter_control'], null),
  def(READ_SOURCE_TOOL, 'read', INV_SOURCE, 'core', { gate: 'source' }),
  def(GREP_SOURCE_TOOL, 'read', INV_SOURCE, 'core', { gate: 'source' }),
  def(REPO_BASH_TOOL, 'read', INV_SOURCE, 'core', { gate: 'repo_bash' }),
  def(MINT_CANARY_TOOL, 'probe', INV_LIVE, 'eager', { gate: 'oracle_host' }),
  def(CHECK_CANARY_TOOL, 'read', INV_LIVE, 'eager', { gate: 'oracle_host' }),
  def(BROWSER_VERIFY_TOOL, 'probe', INV_LIVE, 'eager', { gate: 'oracle_host' }),
  def(SUBMIT_VERIFY_SCRIPT_TOOL, 'verdict', ['investigator'], 'eager', { gate: 'oracle_host' }),
  def(CODE_GRAPH_TOOL, 'read', INV_SOURCE, 'eager', { gate: 'code_graph' }),
  // Proof companions: investigators get them through the static proof surface (`expandOption7ToolSurface`).
  def(INSPECT_EXCHANGE_TOOL, 'read', LIVE, null, { promptRule: INSPECT_EXCHANGE_RULE }),
  def(VERIFY_CLAIM_TOOL, 'verdict', LIVE, 'lazy', { promptRule: VERIFY_CLAIM_RULE }),
  def(RUN_EXPERIMENT_TOOL, 'verdict', LIVE, 'lazy', { promptRule: RUN_EXPERIMENT_RULE }),
  def(PROVE_BOUNDARY_TOOL, 'verdict', LIVE, 'lazy'),
  def(PROVE_HYPOTHESIS_PI_TOOL, 'verdict', LIVE, 'lazy'),
  def(READ_APP_FILES_TOOL, 'read', ['auditor'], null),
  def(SUBMIT_WHITEBOX_HYPOTHESES_TOOL, 'control', ['one_shot'], null),
] as const

type Spec = (typeof TOOL_SPECS)[number]
type ToolName = Spec['schema']['name']
const SPEC_BY_NAME: ReadonlyMap<string, Spec> = new Map(TOOL_SPECS.map(s => [s.schema.name, s]))
const namesWhere = (pred: (spec: Spec) => boolean): readonly ToolName[] =>
  Object.freeze(TOOL_SPECS.filter(pred).map(s => s.schema.name))

/** THE verdict-bearing tool set (compiled drafts, direct oracles, host-adjudicated proofs incl. `prove_hypothesis`). */
export const VERDICT_TOOLS: ReadonlySet<string> = new Set(namesWhere(s => s.kind === 'verdict'))

/** Tools offered to one session family, in registry order. */
export const toolNamesFor = (audience: ToolAudience): readonly string[] =>
  namesWhere(s => s.audiences.includes(audience))

/** Investigator base surface for a run: ungated tools plus every tool whose run capability is present. */
export const investigatorToolNames = (
  gates: Readonly<Record<ToolGate, boolean>>,
): readonly string[] =>
  namesWhere(s => s.audiences.includes('investigator') && (s.gate === undefined || gates[s.gate]))

/** Byte-stable operating rules of every tool that declares one, in registry order. */
export const toolPromptRules = (): readonly string[] =>
  TOOL_SPECS.flatMap(s => (s.promptRule ? [s.promptRule] : []))

type CountedName<C extends CounterKey> = Extract<Spec, { readonly counterKey: C }>['schema']['name']
/** Per-run tool mix: `core` slots always present, `eager` / `lazy` slots optional. */
export type Option7ToolMixCounts = Readonly<
  Record<CountedName<'core'>, number> & Partial<Record<CountedName<'eager' | 'lazy'>, number>>
>
type ToolCounters = Record<CountedName<'core' | 'eager'>, number> &
  Partial<Record<CountedName<'lazy'>, number>>

/** Fresh run counters: every `core` / `eager` slot at zero (`lazy` slots appear on first use). */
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

/** Argument refinements the provider schemas cannot express (literal unions the executors switch on). */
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
  readonly verify_corroborated: {
    readonly kind: 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
  }
  readonly submit_specialist_leads: {
    readonly leads: ReadonlyArray<Readonly<Record<string, unknown>>>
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

/** Structured view of a JSON tool summary: the top-level object, or `null` for prose / non-object summaries. */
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

/** Typed result of one tool call: verdict tools report `confirmed` / `rejected` from their structured summary. */
interface ToolOutcome {
  readonly tool: string
  readonly kind: ToolKind | null
  readonly verdict: 'confirmed' | 'rejected' | 'none'
  readonly payload: Readonly<Record<string, unknown>> | null
}

export function toolOutcomeOf(tool: string, summary: string): ToolOutcome {
  const kind = SPEC_BY_NAME.get(tool)?.kind ?? null,
    payload = parseToolSummary(summary)
  const verdict =
    kind !== 'verdict' || !payload
      ? 'none'
      : payload.verified === false
        ? 'rejected'
        : payload.verified === true || payload.confirmed === true
          ? 'confirmed'
          : 'none'
  return { tool, kind, verdict, payload }
}
