/**
 * V10 Phase 2 — Multi-Oracle Tool Handlers (`mint_canary`, `check_canary`, `browser_verify`, `submit_verify_script`).
 *
 * Kept outside `live-adapters.ts` (792/800 LOC) and `option7-coordinator.ts` (798/800 LOC).
 * Wires Kovo's existing host security oracles directly into the Option 7 investigator loop:
 *   - `mint_canary` / `check_canary`: host `CanaryBroker` -> OOB SSRF / webhook / PDF fetch verification
 *   - `browser_verify`: host `resolveScopedBrowserDriverForVerify` -> DOM execution (XSS/CSRF) & redirect oracles
 *   - `submit_verify_script`: plain 5-primitive reproducers (`ctx.http`/`browser`/`canary`/`race`/`oast`) run through
 *     `runAgentScriptProof`; claim-less transcripts are adjudicated by `adjudicateScriptProofTranscript` (never `claims_missing`)
 *   - `code_graph`: run-scoped, zero-shell `CodeGraphPort` queries over the jailed repo root (`code-graph-tool.ts`)
 */
import { createHash } from 'node:crypto'
import { httpMethods } from '../../domain.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { resolveVerifyScriptSubmissionCap } from '../run-safety-budgets.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { Assignment, Run } from '../store.ts'
import { recordWireExchange } from '../verify/exchange-recorder.ts'
import { createFindingSink, type FindingSink } from '../verify/finding-sink.ts'
import { adjudicateTranscriptWithChoreography, mergePathAndQuery, type ExperimentBrokerTransport, type MissingFactSlot, type TranscriptAdjudicationOutcome, type V11OracleClaim } from '../verify/adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { adjudicateScriptProofTranscript, scriptAdjudicationRejectCodes, scriptPreflightReason, scriptWitnessFallback, type ScriptProofAdjudication, type ScriptWitnessFallback } from '../verify/adjudicator/script-proof-adjudication.ts'
import { withReproducerPrimitives } from '../verify/script/plain-reproducer-shim.ts'
import { NON_AUTHZ_ORACLE_FAMILY, nonAuthzScriptUsageHint, type NonAuthzOracleId } from '../verify/compiler/non-authz-trace-verify.ts'
import { QUERY_DIFFERENTIAL_CUSTODY_PATH } from '../verify/compiler/query-differential-script-gate.ts'
import {
  adjudicateReceiptQueryDifferentialCustody, adjudicateScriptNonAuthzCustody, receiptQueryDifferentialOracles,
  scriptNonAuthzCustodyOracleFor, type ReceiptCustodyProofView,
} from '../verify/adjudicator/script-nonauthz-custody.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { bindHostMintsFromRecordedExchanges, bindHostMintsFromSignedTranscript, type HostCanaryMintRecord, type IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof, type AgentScriptProofResult } from '../verify/script/agent-script-proof.ts'
import type { BooleanDiffPreflightRejection } from '../verify/inline/boolean-diff-style-ladder.ts'
import { resolveScopedBrowserDriverForVerify } from '../verify/script/verify-support.ts'
import { liveClaimOpId, liveKisSink, liveTelemetryCounterSink } from '../verify/replay/live-kis-sink.ts'
import type { CrownJewelAsset } from './engine-types.ts'
import { createCodeGraphToolSession, type CodeGraphToolAction, type CodeGraphToolSession } from './code-graph-tool.ts'
import { claimProbeExchangeId, roleTaggedClaimSteps, type ReplayTranscriptExchange } from './finding-narrative.ts'
import { createUniversalProveSinkTap, persistConfirmedScriptProofFinding, settleUniversalWithScriptReceipt } from './script-proof-finding.ts'
import type { V9LiveMetrics, LiveRunGraph } from './live-adapters.ts'
import type { InvestigatorAction, Option7ConfirmedFinding } from './option7-coordinator.ts'
import { classifyV9VerifyRejection, type V9VerifyRejectCodes, withOobBoundaryPivot } from './verify-reject-telemetry.ts'
import { tapAdjudicationOutcome, tapScriptProofRejection } from './verify-reject-leads.ts'
import type { LeadRejectionTap } from '../verify/leads/rejection-tap.ts'
import type { ExploreCapturedWireStore } from '../verify/rpc/explore-rpc-captured.ts'
import type { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import { v9PersonaAdmitsOrigin, v9PersonaOriginScopesFromGrant } from './verify-persona-scope.ts'

function validateVerifyScript(script: string): { ok: boolean; reason?: string } {
  const s = typeof script === 'string' ? script.trim() : ''
  if (!s) return { ok: false, reason: 'empty verification script' }
  if (s.length > 128 * 1024) return { ok: false, reason: 'verification script exceeds 128 KiB' }
  if (!s.includes('export default')) return { ok: false, reason: 'verification script must export default async function (ctx)' }
  return { ok: true }
}

// Retired arbitrary per-run script cap (`VERIFY_SCRIPT_CAP_REACHED`); only operator run budgets + identical-script loop detection apply.

export interface MintCanaryArgs { readonly label?: string; readonly purpose?: string; readonly origin?: string; /** Victim/attacker persona that owns a tenancy `victim_seed` / `attacker_mutation` canary (host ledger owner). */ readonly principalId?: string }
export interface MintCanaryOutcome { readonly token: string; readonly httpUrl: string; readonly url: string; readonly dnsHost: string; readonly listenerActive: boolean; readonly dnsListenerActive: boolean; readonly synthetic: boolean }
export interface CheckCanaryArgs { readonly token: string }
export interface CheckCanaryOutcome {
  readonly token: string; readonly found: boolean; readonly hit: boolean; readonly triggered: boolean; readonly hitCount: number
  readonly hits: ReadonlyArray<{ readonly protocol: 'http' | 'dns'; readonly method: string; readonly path: string; readonly remoteIp: string; readonly receivedAt: string }>
  readonly detail: Record<string, unknown> | null
}
export interface BrowserVerifyArgs { readonly url?: string; readonly origin?: string; readonly path?: string; readonly principalId?: string; readonly waitForSelector?: string; readonly expectedSentinel?: string; readonly timeoutMs?: number }
export interface BrowserVerifyOutcome {
  readonly ok: boolean; readonly wireSent: boolean; readonly url?: string; readonly finalUrl?: string; readonly status?: number; readonly title?: string; readonly executedSentinels?: readonly string[]
  readonly expectedSentinelMatched?: boolean; readonly redirectedOffOrigin?: boolean; readonly domPreview?: string; readonly errorCode?: string; readonly message?: string
}

export interface SubmitVerifyScriptArgs {
  readonly script: string
  readonly title?: string
  readonly vulnClass?: string
  readonly leadId?: string
  readonly timeoutMs?: number
}

export interface SubmitVerifyScriptOutcome {
  readonly confirmed: boolean
  readonly reason: string
  readonly composite?: boolean
  readonly findingId?: string
  readonly origin?: string
  readonly method?: string
  readonly path?: string
  readonly vulnClass?: string
  /** Every finding persisted by this submission (a settled universal `ctx.prove.*` plus any co-confirmed script receipt). */
  readonly findingIds?: readonly string[]
  readonly errorCode?: string
  /** Enum-safe rejection stage (same leak-free contract as `v9.option7.verify_result`); absent when confirmed. */
  readonly failedStage?: string
  /** Enum-safe rejecting component; absent when confirmed. */
  readonly rejectedBy?: string
  /** Bounded, redacted stderr snippet from the failed script attempt (never contains raw secrets). */
  readonly stderrPreview?: string
  /** Concise SDK usage hint surfaced on preflight / claims_missing / script execution rejections. */
  readonly usageHint?: string
  /** Transcript-adjudicated rejections only: typed missing evidence slots, fixed host recovery hint. */
  readonly missingFacts?: readonly MissingFactSlot[]; readonly recoveryHint?: string
  /**
   * Host path that settled the verdict: the adjudicator on transcript-adjudicated rejections and confirmations, and on
   * single-hop receipt confirmations `single_hop_kernel` (or the family custody kernel that re-judged it). Absent on
   * universal `ctx.prove.*` and composite confirmations.
   */
  readonly adjudicatorPath?: TranscriptAdjudicationOutcome['adjudicatorPath']
  /** Recorded-transcript rejections only: adjudicable exchanges left unscanned past `OPTION7_RECORDED_ADJUDICATION_MAX_CANDIDATES`. */
  readonly adjudicationCandidatesTruncated?: number
  /**
   * Host-internal (never rendered to the model): a claim-less AuthZ transcript rejected solely for a missing seed /
   * control exchange, handed to `verify_finding`'s witness replay instead of a final `claims_missing`.
   */
  readonly witnessFallback?: ScriptWitnessFallback
}

const SUBMIT_SCRIPT_USAGE_HINT =
  'Export `export default async function (ctx) { await ctx.prove.isolation({...}) }` (no imports): settle via ctx.prove.' +
  '{isolation,mutation,headerContract,revocation,conservation}; ctx.http / ctx.browser / ctx.canary(label) / ctx.oast(label) ' +
  '/ ctx.race only gather host-recorded context.'

/** Host-preflight rejections that never reach the kernel (fixed codes, never derived from script or reason text). */
const SUBMIT_PREFLIGHT_REJECT_CODES = {
  INVALID_VERIFY_SCRIPT: { failedStage: 'script_validation_failed', rejectedBy: 'host_preflight' },
  IDENTICAL_SCRIPT_LOOP: { failedStage: 'identical_script_loop', rejectedBy: 'host_loop_guard' },
} as const satisfies Record<string, V9VerifyRejectCodes>

const SCRIPT_DIAG_HINT_REASONS: ReadonlySet<string> = new Set(['claims_missing', 'script_failed', 'invalid_result', 'receipt_unbuildable'])
/** A failed non-AuthZ `ctx.prove.*` proof (5xx probe / oracle re-check) also gets its class hint, never silence. */
const CLASS_DIAG_HINT_REASONS: ReadonlySet<string> = new Set([...SCRIPT_DIAG_HINT_REASONS, 'probe_unhealthy', 'oracle_failed'])

function extractRedactedScriptDiagnostics(
  proof: AgentScriptProofResult,
  secrets: readonly NamedSecret[],
  fallbackHint: string = SUBMIT_SCRIPT_USAGE_HINT,
  classAware = false,
): { readonly stderrPreview?: string; readonly usageHint?: string } {
  const rawStderr = proof.verdict.stderrPreview?.trim()
    || proof.verdict.attempts.map(a => (typeof a.stderr === 'string' ? a.stderr.trim() : '')).filter(Boolean).join('\n')
  const stderrPreview = rawStderr ? redact(rawStderr, secrets).trim().slice(0, 400) : ''
  const hintReasons = classAware ? CLASS_DIAG_HINT_REASONS : SCRIPT_DIAG_HINT_REASONS
  const rawHint = proof.verdict.usageHint?.trim()
    || (hintReasons.has(proof.verdict.reason) ? fallbackHint : '')
  const usageHint = rawHint ? redact(rawHint, secrets).trim().slice(0, 320) : ''
  return { ...(stderrPreview ? { stderrPreview } : {}), ...(usageHint ? { usageHint } : {}) }
}

/** Zero-exchange booleanDiff preflight drained while adjudicating each script proof (keyed by the proof object). */
const drainedPreflights = new WeakMap<object, BooleanDiffPreflightRejection>()
function adjudicateScriptProofWithPreflight(input: Parameters<typeof adjudicateScriptProofTranscript>[0]): ScriptProofAdjudication | null {
  return adjudicateScriptProofTranscript({ ...input, onPreflightDrained: d => { drainedPreflights.set(input.proof, d) } })
}

type ScriptRejectDiag = { readonly stderrPreview?: string; readonly usageHint?: string }
type ScriptRejectAdj = ScriptProofAdjudication | null
/**
 * A rejected claim-less script whose host `ctx.prove.*` preflight already named the defect: its exact reason and
 * actionable hint (verbatim, never clipped) replace the `claims_missing` boilerplate and the generic class hint.
 * A blind-webhook OOB boundary rejection keeps its exact `failedStage` and the Mode D `ctx.prove.oob` pivot hint.
 */
function preflightRejectDiagnostics(
  adj: ScriptProofAdjudication | null,
  proof: AgentScriptProofResult,
  secrets: readonly NamedSecret[],
  scriptHint: string,
  classAware: boolean,
  codes: V9VerifyRejectCodes,
): { readonly reason: string | null; readonly diag: ScriptRejectDiag; readonly codes: V9VerifyRejectCodes; readonly adj: ScriptRejectAdj } {
  const base = extractRedactedScriptDiagnostics(proof, secrets, scriptHint, classAware)
  const drained = adj ? undefined : drainedPreflights.get(proof)
  const hint = drained?.hint ? redact(drained.hint, secrets).trim() : ''
  const reason = adj ? null : drained?.reason || scriptPreflightReason(proof.verdict)
  return { reason, ...withOobBoundaryPivot({ codes, diag: hint ? { ...base, usageHint: hint } : base, adj }, [proof.verdict, adj]) }
}

export interface VerifyScriptSubmissionBudget { readonly cap: number; readonly used: number; readonly remaining: number; readonly source: 'operator_run_budget' }

/** One host-adjudicated recorded-transcript claim verdict: enum-safe codes + typed `missingFact`; persisted as a finding when confirmed. */
export interface HostAdjudicatedToolOutcome {
  readonly confirmed: boolean; readonly reason: string; readonly oracleId: string; readonly adjudicatorPath: string; readonly vulnClass: string
  readonly rejectedBy: string | null; readonly missingFact: MissingFactSlot | null; readonly recoveryHint?: string; readonly exchangeIds: readonly string[]
  readonly replayVerifiedCount?: number; readonly findingId?: string; readonly origin?: string; readonly method?: string; readonly path?: string
}
export type SubmitVerifyScriptHandler = ((args: SubmitVerifyScriptArgs) => Promise<SubmitVerifyScriptOutcome>) & {
  readonly getScriptBudget?: () => VerifyScriptSubmissionBudget
  /** Host-bound (ledger / role premises / provenance / personas) v11 claim adjudicator over an explicit host-recorded transcript. */
  readonly adjudicateClaim?: (claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string) => Promise<HostAdjudicatedToolOutcome>
}

export interface Option7OracleHandlers {
  readonly mintCanary?: (args: MintCanaryArgs) => Promise<MintCanaryOutcome>
  readonly checkCanary?: (args: CheckCanaryArgs) => Promise<CheckCanaryOutcome>
  readonly browserVerify?: (args: BrowserVerifyArgs) => Promise<BrowserVerifyOutcome>
  readonly submitVerifyScript?: SubmitVerifyScriptHandler
  readonly getVerifyScriptBudget?: () => VerifyScriptSubmissionBudget
  /** Run-scoped `code_graph` session (bound to the run's repo root; `dispose()` releases its cached index). */
  readonly codeGraph?: CodeGraphToolSession
}

export type OracleToolAction =
  | Extract<InvestigatorAction, { tool: 'mint_canary' | 'check_canary' | 'browser_verify' }>
  | CodeGraphToolAction

export interface OracleToolDispatchContext {
  readonly allowedOrigins: readonly string[]
  readonly oracleHandlers?: Option7OracleHandlers | null
  readonly confirmed: Option7ConfirmedFinding[]
  readonly confirmedEndpoints?: ConfirmedEndpointLedger
  readonly notes: string[]
  readonly onWireProgress?: () => void
}

function normalizeTargetUrl(
  args: Pick<BrowserVerifyArgs, 'url' | 'origin' | 'path'>,
  allowedOrigins: readonly string[],
): { ok: true; url: string; origin: string } | { ok: false; errorCode: string; message: string } {
  const rawUrl = typeof args.url === 'string' ? args.url.trim() : ''
  const rawOrigin = typeof args.origin === 'string' ? args.origin.trim() : ''
  const rawPath = typeof args.path === 'string' ? args.path.trim() : '/'
  let candidate = rawUrl
  if (!candidate && rawOrigin) {
    const cleanPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
    candidate = `${rawOrigin.replace(/\/+$/, '')}${cleanPath}`
  }
  if (!candidate) return { ok: false, errorCode: 'INVALID_TOOL_ARGS', message: 'browser_verify requires `url` or `origin` + `path`.' }
  let parsed: URL
  try { parsed = new URL(candidate) } catch {
    return { ok: false, errorCode: 'MALFORMED_URL', message: `browser_verify target URL is not parseable: ${candidate.slice(0, 120)}` }
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, errorCode: 'MALFORMED_ORIGIN', message: `browser_verify only permits http(s) origins (got ${parsed.protocol}).` }
  }
  const origin = parsed.origin.toLowerCase()
  if (allowedOrigins.length > 0 && !allowedOrigins.includes(origin)) {
    return { ok: false, errorCode: 'ORIGIN_NOT_ALLOWED', message: `Origin '${origin}' is not in the approved live origins for this run.` }
  }
  return { ok: true, url: parsed.toString(), origin }
}

/** Host claim choreography broker: every arm is a fresh brokered request as its persona (host credentials + CSRF bound), persisted and captured as a replay step. */
function buildLiveExperimentTransport(deps: {
  readonly host: LiveRunGraph
  readonly run: Run; readonly assignment: Assignment; readonly grant: Grant; readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
}): (steps: ReplayTranscriptExchange[], recorded?: RecordedRequestExchange[]) => ExperimentBrokerTransport {
  const { host, run, assignment, grant, secrets, metrics } = deps
  return (steps, recorded) => ({
      async sendHttp(arm) {
        const p = arm.principalId && arm.principalId !== 'anon' && grant.personas?.has(arm.principalId) ? arm.principalId : undefined
        const res = await host.broker.executeHttp({
          origin: arm.origin, method: arm.method.toUpperCase() as typeof httpMethods[number], pathAndQuery: mergePathAndQuery(arm.path, arm.query), headers: { ...(arm.headers ?? {}) },
          ...(arm.body !== undefined ? { body: arm.body } : {}), ...(p ? { persona: p, csrfBind: true } : {}),
          runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets,
        }, grant, host.signal)
        metrics.probesSent += 1
        const saved = recordWireExchange(host.storage, { run, assignmentId: assignment.id, exchange: res, secrets, requestedPersona: p })
        steps.push({ exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, status: res.status, personaHandle: res.personaHandle ?? p ?? null, sessionRole: EXPERIMENT_CONTROL_ROLES.has(arm.role) ? 'control' : 'probe' })
        recorded?.push({ exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, ...(p ? { persona: p } : {}), ...(arm.body !== undefined ? { requestBody: arm.body } : {}), status: res.status, timestampMs: Date.now() })
        return { exchangeId: saved.id, status: res.status, headers: res.respHeaders, body: res.body }
      },
  })
}
const EXPERIMENT_CONTROL_ROLES: ReadonlySet<string> = new Set(['anon_control', 'denied_control', 'privileged_control', 'before_readback', 'after_readback', 'attacker_baseline'])
/** Recorded-transcript claim adjudicator over ONE host choreography seam (live broker sender, v11 env gate). */
function buildLiveExperimentRunner(deps: Parameters<typeof buildLiveExperimentTransport>[0] & { readonly hostMintLedger?: HostCanaryMintRecord[]; readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly credentialProvenance?: CredentialProvenanceStore | null }) {
  const brokerFor = buildLiveExperimentTransport(deps), personas = deps.grant.personas ?? new Map(), credentialProvenance = deps.credentialProvenance ?? null
  const hostHints = { ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}), ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}) }
  return {
    // LIVE transcript; choreographed controls are brokered, persisted + cited like arms
    async adjudicateLiveClaim(
      claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string,
    ): Promise<{ readonly out: TranscriptAdjudicationOutcome; readonly hostSteps: ReplayTranscriptExchange[] }> {
      bindHostMintsFromRecordedExchanges(deps.hostMintLedger, recorded, personas)
      const choreoRecorded: RecordedRequestExchange[] = [], broker = brokerFor([], choreoRecorded)
      const out = await adjudicateTranscriptWithChoreography({ v11Claim: claim, recordedExchanges: recorded, personas,
        kisSink: liveKisSink(deps.host.storage, deps.run.id, liveClaimOpId(claim, recorded)), ...(vulnClassHint ? { vulnClassHint } : {}),
        ...hostHints, credentialProvenance, sendAsPersona: (persona, req) => broker.sendHttp({ ...req, principalId: persona }),
        custodyLease: deps.host.tenantCustodyLease, signal: deps.host.signal,
        onSecondaryFkScanTruncated: liveTelemetryCounterSink(deps.host.storage, deps.run.id, 'v9.option7.telemetry_counter') })
      const cited = [...recorded, ...choreoRecorded].filter(ex => out.exchangeIds.includes(ex.exchangeId))
      const hostSteps = roleTaggedClaimSteps(cited, {
        probeExchangeId: claimProbeExchangeId(claim), targetPathAndQuery: out.receiptRow?.receipt.target.pathAndQuery ?? null,
      })
      return { out, hostSteps }
    },
  }
}

/** The `query_differential` oracle an exact (normalized) class label names, else null (same keys as verify_finding's gate). */
const queryDifferentialOracleOf = (label: string | null | undefined): NonAuthzOracleId | null => {
  const oracle = scriptNonAuthzCustodyOracleFor(label)
  return oracle && NON_AUTHZ_ORACLE_FAMILY[oracle] === 'query_differential' ? oracle : null
}

/** One `submit_verify_script` confirmation awaiting persistence: the host path that settled it and its confirmed classes. */
export interface QueryDifferentialPrePersistInput {
  readonly proof: ReceiptCustodyProofView
  readonly runId: string
  readonly vulnClassHint?: string | null
  /** Host adjudicator path that settled the confirmation (`v8_family_kernel` passes untouched). */
  readonly adjudicatorPath?: string
  /** Receipt / composite terminal / adjudicated / universal classes of the confirmation. */
  readonly confirmedClasses: readonly (string | null | undefined)[]
}

/**
 * The ONE pre-persist `query_differential` custody gate for every `submit_verify_script` confirmation path (single-hop
 * receipt, composite receipt, transcript adjudication, universal `ctx.prove.*`). When the routing hint or a confirmed
 * class is in the family and the confirmation was not settled by the family's custody kernel, the host transcript is
 * re-judged by `adjudicateScriptNonAuthzCustody`: its outcome replaces the confirmation (a custody confirmation carries
 * the kernel's own receipt row; a rejection means no finding row is ever written). `null` = not gated.
 */
export function gateQueryDifferentialCustodyPrePersist(input: QueryDifferentialPrePersistInput): TranscriptAdjudicationOutcome | null {
  if (input.adjudicatorPath === QUERY_DIFFERENTIAL_CUSTODY_PATH) return null
  const oracles = new Set<NonAuthzOracleId>()
  for (const label of [input.vulnClassHint, ...input.confirmedClasses]) {
    const oracle = queryDifferentialOracleOf(label)
    if (oracle) oracles.add(oracle)
  }
  const verification = input.proof.receipt?.verification
  if (verification?.confirmed === true) for (const o of receiptQueryDifferentialOracles(verification, input.vulnClassHint)) oracles.add(o)
  if (oracles.size === 0) return null
  const origins = new Map<string, string>()
  for (const r of input.proof.transcriptRecords ?? []) {
    const origin = r.request?.origin?.trim()
    if (origin) origins.set(r.exchangeId, origin)
  }
  let rejected: TranscriptAdjudicationOutcome | null = null
  for (const oracle of oracles) {
    const out = adjudicateScriptNonAuthzCustody(oracle, input.proof.hostTranscript ?? {}, input.runId, origins)
    if (out.confirmed && out.receiptRow) return out
    rejected ??= out.confirmed ? { ...out, confirmed: false } : out
  }
  return rejected
}

/**
 * Universal `ctx.prove.*` verdicts persist from INSIDE the script run (never via the custody kernel): one whose routing hint
 * or class is in the `query_differential` family is refused before the run sink writes a row (fail closed; the script
 * sees a typed RPC error) and recorded in `blockedClasses` for the pre-persist gate.
 */
export function queryDifferentialCustodySink(
  sink: FindingSink, vulnClassHint?: string | null,
): FindingSink & { readonly blockedClasses: readonly string[] } {
  const blockedClasses: string[] = []
  return {
    blockedClasses,
    confirm: outcome => {
      if (queryDifferentialOracleOf(vulnClassHint) || queryDifferentialOracleOf(outcome.vulnClass)) {
        blockedClasses.push(outcome.vulnClass)
        throw new Error('query_differential_custody_missing: only host-stamped boolean pair rounds (ctx.prove.booleanDiff) can confirm this class.')
      }
      return sink.confirm(outcome)
    },
    adoptPersisted: ref => sink.adoptPersisted(ref),
    get confirmedPersisted() { return sink.confirmedPersisted },
  }
}

/** Build the live host-backed oracle tool handlers wired to `host.canaryBroker`, scoped browser, and `runAgentScriptProof`. */
/** Live-seam inputs for {@link createV9LiveOracleHandlers}. */
interface V9LiveOracleHandlerDeps {
  readonly host: LiveRunGraph
  readonly run: Run
  readonly assignment: Assignment
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly approvedOrigins: readonly string[]
  readonly verifyBackend: WorkerBackend | null
  /** Jailed white-box repo root for `code_graph`; absent/null makes `code_graph` fail closed with `REPO_ROOT_UNAVAILABLE`. */
  readonly repoRoot?: string | null
  /** Optional SHARED run host-minted canary ledger (bound in place by `bindHostMintsFromRecordedExchanges`) + role premises + derived credential provenance for transcript adjudication. */
  readonly hostMintLedger?: HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  /** Optional explicit USD budget override (kept for call-site compatibility; operator run budget applies). */
  readonly budgetUsd?: number
  /** Optional env map (kept for call-site compatibility). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Run-bound `FindingSink` (live seam); absent => a sink writing through to `metrics.confirmedPersisted`. */
  readonly findingSink?: FindingSink
  /** C19 W1 silent kernel-rejection tap into the run's review-lead escrow (never changes a tool response). */
  readonly leadTap?: LeadRejectionTap
  /** C22 `SwarmContextBudget.toolResultBytes`: the `code_graph` result byte budget. */
  readonly toolResultBytes?: number
  /** Run Plane-1 captured wire templates (`RunGraph.capturedWireVault`): script `ctx.prove.*({ captureId })` seeds. */
  readonly capturedWireStore?: ExploreCapturedWireStore
}

export function createV9LiveOracleHandlers(deps: V9LiveOracleHandlerDeps): Option7OracleHandlers {
  const { host, run, assignment, grant, secrets, metrics, approvedOrigins, verifyBackend } = deps
  const sink = deps.findingSink ?? createFindingSink({ storage: host.storage, run, assignment, secrets, metrics })
  const compositeOpts = buildCompositeVerifyOptionsFromGrant(grant)
  const personaOriginScopes = v9PersonaOriginScopesFromGrant(grant)
  // Advisory telemetry snapshot only (no VERIFY_SCRIPT_CAP_REACHED micro-cap enforced).
  const advisoryBudgetScale = resolveVerifyScriptSubmissionCap({
    ...(deps.budgetUsd !== undefined ? { budgetUsd: deps.budgetUsd } : typeof run.budgetUsd === 'number' ? { budgetUsd: run.budgetUsd } : {}),
    ...(deps.env ? { env: deps.env } : {}),
  })
  let scriptSubmissions = 0
  let identicalLoopRejectedCount = 0
  const rejectedScriptDigests = new Set<string>()
  const isOperatorBudgetExhausted = (): boolean => {
    try {
      return typeof host.storage.checkBudgetExceeded === 'function' && host.storage.checkBudgetExceeded(run.id) === true
    } catch { return false }
  }
  const getScriptBudget = (): VerifyScriptSubmissionBudget => ({
    cap: Number.MAX_SAFE_INTEGER,
    used: scriptSubmissions,
    remaining: isOperatorBudgetExhausted() ? 0 : Math.max(advisoryBudgetScale.cap, Number.MAX_SAFE_INTEGER),
    source: 'operator_run_budget',
  })

  const submitVerifyScript: SubmitVerifyScriptHandler = Object.assign(
    async (args: SubmitVerifyScriptArgs): Promise<SubmitVerifyScriptOutcome> => {
      // Class-aware repair hint: a non-AuthZ class (sqli_boolean -> ctx.prove.booleanDiff) never gets the AuthZ idiom.
      const classHint = nonAuthzScriptUsageHint(args.vulnClass), scriptHint = classHint ?? SUBMIT_SCRIPT_USAGE_HINT
      // Every rejection carries enum-only `failedStage` / `rejectedBy` codes; reason text stays redacted and is never a code source.
      const emit = (confirmed: boolean, reason: string, composite: boolean, codes: V9VerifyRejectCodes | null, errorCode: string | null = null, findingId: string | null = null, extraDetail?: Record<string, unknown>): void => {
        try {
          host.storage.event(run.id, 'v9.option7.submit_verify_script', `submit_verify_script ${confirmed ? 'confirmed' : 'rejected'}: ${reason}`, {
            assignmentId: assignment.id, leadId: args.leadId ?? null, vulnClass: args.vulnClass ?? null, confirmed, composite, reason,
            ...(findingId ? { findingId } : {}), ...(codes ?? {}), ...(errorCode ? { errorCode } : {}), ...(extraDetail ?? {}),
          })
        } catch { /* ignore if closed */ }
      }
      const reject = (errorCode: string | null, rawReason: string, codes: V9VerifyRejectCodes, diag?: { readonly stderrPreview?: string; readonly usageHint?: string }, extraDetail?: Record<string, unknown>, adj?: ScriptProofAdjudication | null): SubmitVerifyScriptOutcome => {
        const reason = redact(rawReason, secrets).slice(0, 240)
        // Event detail gets enum values only (never hint prose); adjudicated transcripts never surface the legacy claim-DSL hint.
        const missingFacts: MissingFactSlot[] = adj?.missingFact ? [adj.missingFact] : []
        const usageHint = adj ? (adj.recoveryHint ?? scriptHint) : diag?.usageHint
        emit(false, reason, false, codes, errorCode, null, { ...(extraDetail ?? {}), ...(adj ? { adjudicationTrigger: adj.trigger, adjudicatorPath: adj.adjudicatorPath, missingFacts } : {}) })
        return {
          confirmed: false, reason, ...(errorCode ? { errorCode } : {}), ...codes,
          ...(diag?.stderrPreview ? { stderrPreview: diag.stderrPreview } : {}),
          ...(usageHint ? { usageHint } : {}),
          ...(adj ? { missingFacts, adjudicatorPath: adj.adjudicatorPath, ...(adj.recoveryHint ? { recoveryHint: adj.recoveryHint } : {}) } : {}),
        }
      }
      const check = validateVerifyScript(args.script)
      if (!check.ok) {
        const codes = SUBMIT_PREFLIGHT_REJECT_CODES.INVALID_VERIFY_SCRIPT
        return reject('INVALID_VERIFY_SCRIPT', check.reason ?? 'invalid script', codes, { usageHint: scriptHint })
      }
      if (isOperatorBudgetExhausted()) {
        throw new BudgetExceededError('Operator run spend or request budget exceeded.')
      }
      const trimmedScript = args.script.trim()
      const scriptLoopKey = createHash('sha256').update(`${args.vulnClass ?? ''}\n${trimmedScript}`, 'utf8').digest('hex')
      if (rejectedScriptDigests.has(scriptLoopKey)) {
        identicalLoopRejectedCount += 1
        return reject(
          'IDENTICAL_SCRIPT_LOOP',
          'Identical reproducer script was already rejected in this run; modify the script or pivot to another hypothesis.',
          SUBMIT_PREFLIGHT_REJECT_CODES.IDENTICAL_SCRIPT_LOOP,
          undefined,
          { scriptSubmissionsUsed: scriptSubmissions, identicalLoopRejectedCount },
        )
      }
      if (!verifyBackend) {
        return reject('VERIFY_BACKEND_UNAVAILABLE', 'Confirmation kernel worker backend is unavailable for script execution.', classifyV9VerifyRejection({ gap: 'v9_no_verify_backend' }))
      }
      scriptSubmissions += 1
      const title = (args.title ?? 'v11 plain brokered reproducer').trim().slice(0, 160)
      // The staged worker SDK is `kovo_verify.ts`; bridge the plain 5-primitive names onto it (persisted verbatim so retest replays identically).
      const executedScript = withReproducerPrimitives(trimmedScript, { vulnClass: args.vulnClass ?? null }) // purpose-less ctx.canary.mint defaults per vulnClass
      const qdSink = queryDifferentialCustodySink(sink, args.vulnClass) // universal family verdicts never write a row
      const universal = createUniversalProveSinkTap(qdSink, secrets, (o, d) => emit(true, o.reason, false, null, null, o.findingId, d))
      try {
        const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
        const proofRaw = await runAgentScriptProof({
          script: executedScript, runtime: 'ts', title,
          broker: host.broker, grant, backend: verifyBackend,
          runId: run.id,
          assignmentId: assignment.id,
          targetOrigins: approvedOrigins,
          signal: host.signal,
          canaryBroker: host.canaryBroker, ...(classHint ? { usageHint: classHint } : {}),
          capabilityVault: custody.vault, ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}), // script tenancy mints must reach the adjudicator's ledger
          ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
          findingSink: universal.sink, // universal ctx.prove.* verdicts persist exactly once, from the script's VerifyRpcServer
          ...(deps.capturedWireStore ? { capturedWireStore: deps.capturedWireStore } : {}),
          ...(args.vulnClass ? { defaultVulnClass: args.vulnClass } : {}),
        })
        // A single-hop-confirmed query_differential receipt (sqli_error / nosqli error signature, ...) must also clear the
        // family's host custody kernel; a rejection strips the receipt so it is neither persisted nor co-persisted.
        const custodyGate = adjudicateReceiptQueryDifferentialCustody(proofRaw, run.id, args.vulnClass)
        const custodyTrigger = 'non_authz_custody_class' as const
        const custodyReject = custodyGate && !custodyGate.confirmed ? { ...custodyGate, trigger: custodyTrigger } : null
        let proof: AgentScriptProofResult = custodyReject ? { ...proofRaw, receipt: null } : proofRaw
        // Pre-persist query_differential custody (every path, BEFORE any row is written): unsettled family receipts are stripped.
        const qdGate = (adjudicatorPath: string | undefined, confirmedClasses: readonly (string | null | undefined)[]) =>
          gateQueryDifferentialCustodyPrePersist({ proof, runId: run.id, vulnClassHint: args.vulnClass ?? null,
            ...(adjudicatorPath ? { adjudicatorPath } : {}), confirmedClasses })
        const comp0 = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single0 = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        const receiptPath = comp0 ? 'composite_kernel' : single0 ? (custodyGate?.adjudicatorPath ?? 'single_hop_kernel') : undefined
        const receiptGate = proof.verdict.confirmed && receiptPath ? qdGate(receiptPath, [comp0?.verification.terminalVulnClass,
          comp0?.receipt.terminalVulnClass, single0?.verification.vulnClass]) : null
        if (receiptGate) proof = { ...proof, receipt: null, compositeReceipt: null }
        const persistBase = { host, run, assignment, proof, script: executedScript, approvedOrigins, secrets, sink,
          ...(args.vulnClass ? { vulnClassHint: args.vulnClass } : {}) }
        const persistAndEmit = async (reason: string, composite: boolean, r?: ReplayProofReceiptRow) => {
          const p = await persistConfirmedScriptProofFinding({ ...persistBase, ...(r ? { adjudicatedReceiptRow: r } : {}), reason })
          emit(true, reason, composite, null, null, p.findingId); return p
        }
        const settled = universal.settle(); if (settled) return settleUniversalWithScriptReceipt(settled, proof, secrets, persistAndEmit)
        const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        let confirmed = Boolean(proof.verdict.confirmed && (comp || single))
        let rawReason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason ?? 'kernel rejected script'
        let adjudicatedReceiptRow: ReplayProofReceiptRow | undefined
        if (proof.hostTranscript) bindHostMintsFromSignedTranscript(deps.hostMintLedger, proof.hostTranscript, run.id, grant.personas ?? new Map())
        // One authoritative seam: claim-less (plain 5-primitive) transcripts and single-boundary composite
        // `edge_binding` rejections are judged by the HostTranscriptAdjudicator over the HMAC-signed host transcript.
        let adj: ScriptProofAdjudication | null = confirmed ? null : receiptGate ? { ...receiptGate, trigger: custodyTrigger }
          : custodyReject ?? adjudicateScriptProofWithPreflight({
          proof, runId: run.id, personas: grant.personas ?? new Map(),
          ...(args.vulnClass ? { vulnClassHint: args.vulnClass } : {}),
          ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}),
          ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
          credentialProvenance: deps.credentialProvenance ?? null, kisSink: liveKisSink(host.storage, run.id),
          onSecondaryFkScanTruncated: liveTelemetryCounterSink(host.storage, run.id, 'v9.option7.telemetry_counter'),
        })
        // Generic transcript confirmations and universal verdicts refused by `qdSink` clear the same pre-persist gate.
        const lateGate = adj?.confirmed ? qdGate(adj.adjudicatorPath, [adj.vulnClass, adj.receiptRow?.receipt.vulnClass])
          : !confirmed && qdSink.blockedClasses.length > 0 ? qdGate('universal_prove', qdSink.blockedClasses) : null
        if (lateGate) adj = { ...lateGate, trigger: custodyTrigger }
        if (adj) rawReason = adj.reason
        if (adj?.confirmed && adj.receiptRow) { confirmed = true; adjudicatedReceiptRow = adj.receiptRow }
        // Host path that settled a confirmation (verify_finding requires the custody kernel for query_differential).
        const singlePath = single && !comp ? (custodyGate?.adjudicatorPath ?? 'single_hop_kernel') : undefined
        const adjudicatorPath = adj?.confirmed ? adj.adjudicatorPath : singlePath
        if (!confirmed) {
          rejectedScriptDigests.add(scriptLoopKey)
          const codes = adj ? scriptAdjudicationRejectCodes(adj) : classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: proof.verdict.reason, kernelRejectedBy: proof.verdict.rejectedBy })
          tapScriptProofRejection(deps.leadTap, adj, proof, args.vulnClass) // C19 W1 silent tap (response unchanged)
          const pf = preflightRejectDiagnostics(adj, proof, secrets, scriptHint, classHint !== null, codes)
          const rejected = reject(null, pf.reason ?? rawReason, pf.codes, pf.diag, undefined, pf.adj)
          const witnessFallback = scriptWitnessFallback(proof, adj, run.id) // C25 Mode-D: host witness replay, not claims_missing
          return witnessFallback ? { ...rejected, witnessFallback } : rejected
        }
        const reason = redact(rawReason, secrets).slice(0, 240)
        const persisted = await persistAndEmit(reason, Boolean(comp), adjudicatedReceiptRow)
        return { confirmed, reason, composite: Boolean(comp), findingId: persisted.findingId, origin: persisted.origin,
          method: persisted.method, path: persisted.path, vulnClass: persisted.vulnClass, ...(adjudicatorPath ? { adjudicatorPath } : {}) }
      } catch (err) {
        if (err instanceof BudgetExceededError || host.signal.aborted) throw err
        const universalOutcome = universal.settle(); if (universalOutcome) return universalOutcome // throw after confirm keeps it
        rejectedScriptDigests.add(scriptLoopKey)
        const rawMsg = err instanceof Error ? err.message : String(err)
        return reject('VERIFY_SCRIPT_ERROR', rawMsg, classifyV9VerifyRejection({ gap: 'v9_kernel_script_error' }), {
          stderrPreview: redact(rawMsg, secrets).slice(0, 400),
          usageHint: scriptHint,
        })
      }
    },
    { getScriptBudget },
  )

  // One authoritative persistence seam for host-adjudicated recorded-transcript claim verdicts (enum-only event detail).
  const tool = 'verify_claim'
  const settleAdjudication = async (
    out: TranscriptAdjudicationOutcome, hostSteps: readonly ReplayTranscriptExchange[], vulnClassHint?: string,
  ): Promise<HostAdjudicatedToolOutcome> => {
    const reason = redact(out.reason, secrets).slice(0, 240), confirmed = out.confirmed && out.receiptRow !== undefined
    const base: HostAdjudicatedToolOutcome = { confirmed: false, reason, oracleId: out.oracleId, adjudicatorPath: out.adjudicatorPath, vulnClass: out.vulnClass, rejectedBy: confirmed ? null : (out.rejectedBy ?? 'host_transcript_adjudicator'), missingFact: confirmed ? null : out.missingFact, ...(!confirmed && out.recoveryHint ? { recoveryHint: out.recoveryHint } : {}), exchangeIds: [...out.exchangeIds], ...(out.replayVerifiedCount !== undefined ? { replayVerifiedCount: out.replayVerifiedCount } : {}) }
    const cited = hostSteps.filter(st => out.exchangeIds.includes(st.exchangeId)) // receipt-cited exchanges only (never earlier replay passes)
    const persisted = confirmed ? await persistConfirmedScriptProofFinding({
      host, run, assignment, script: null, adjudicatedReceiptRow: out.receiptRow!, reason, approvedOrigins, secrets, sink,
      hostSteps: cited.length > 0 ? cited : hostSteps.slice(-8), ...(vulnClassHint ? { vulnClassHint } : {}),
    }) : null
    if (!persisted) tapAdjudicationOutcome(deps.leadTap, out) // C19 W1 silent tap (response unchanged)
    try { host.storage.event(run.id, `v9.option7.${tool}`, `${tool} ${persisted ? 'confirmed' : 'rejected'} (${out.oracleId})`, { assignmentId: assignment.id, confirmed: Boolean(persisted), oracleId: out.oracleId, adjudicatorPath: out.adjudicatorPath, ...(persisted ? { findingId: persisted.findingId } : { rejectedBy: base.rejectedBy, missingFacts: base.missingFact ? [base.missingFact] : [] }) }) } catch { /* ignore if closed */ }
    return persisted ? { ...base, confirmed: Boolean(out.confirmed && persisted), findingId: persisted.findingId, origin: persisted.origin, method: persisted.method, path: persisted.path, vulnClass: persisted.vulnClass } : base
  }
  const { adjudicateLiveClaim } = buildLiveExperimentRunner(deps)
  const adjudicateClaim = async (
    claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string,
  ): Promise<HostAdjudicatedToolOutcome> => {
    const { out, hostSteps } = await adjudicateLiveClaim(claim, recorded, vulnClassHint)
    return settleAdjudication(out, hostSteps, vulnClassHint)
  }

  return {
    codeGraph: createCodeGraphToolSession({ repoRoot: deps.repoRoot ?? null, toolResultBytes: deps.toolResultBytes }),
    getVerifyScriptBudget: getScriptBudget,
    submitVerifyScript: Object.assign(submitVerifyScript, { adjudicateClaim }),
    async mintCanary(args) {
      const label = (args.label ?? args.purpose ?? 'v10-oob-ssrf').trim().slice(0, 120) || 'v10-oob-ssrf'
      const origin = typeof args.origin === 'string' && args.origin.trim() ? args.origin.trim().toLowerCase() : approvedOrigins[0]
      const minted = host.canaryBroker.mintCanary(run.id, label, origin, { storage: host.storage, assignmentId: assignment.id })
      return {
        token: minted.token,
        httpUrl: minted.httpUrl,
        url: minted.url,
        dnsHost: minted.dnsHost,
        listenerActive: minted.listenerActive,
        dnsListenerActive: minted.dnsListenerActive,
        synthetic: minted.synthetic,
      }
    },

    async checkCanary(args) {
      const token = (args.token ?? '').trim()
      const res = host.canaryBroker.checkCanary(token, { storage: host.storage, runId: run.id })
      if (res.hit) {
        try {
          host.storage.event(run.id, 'v9.option7.oob_canary_hit', `OOB canary callback observed (${res.hits.length} hit(s)).`, {
            assignmentId: assignment.id, hitCount: res.hits.length, protocol: res.hits[0]?.protocol ?? 'http',
          })
        } catch { /* ignore if closed */ }
      }
      return {
        token,
        found: res.found,
        hit: res.hit,
        triggered: res.triggered,
        hitCount: res.hits.length,
        hits: res.hits.slice(-10).map(h => ({
          protocol: h.protocol,
          method: h.method,
          path: redact(h.path, secrets).slice(0, 200),
          remoteIp: h.remoteIp,
          receivedAt: h.receivedAt,
        })),
        detail: res.detail ? { hitCount: res.hits.length, protocol: res.hits[0]?.protocol ?? 'http' } : null,
      }
    },

    async browserVerify(args) {
      const resolved = normalizeTargetUrl(args, approvedOrigins)
      if (!resolved.ok) return { ok: false, wireSent: false, errorCode: resolved.errorCode, message: resolved.message }
      const rawPrincipal = typeof args.principalId === 'string' ? args.principalId.trim() : ''
      const personaHandle = rawPrincipal && rawPrincipal.toLowerCase() !== 'anon' && rawPrincipal.toLowerCase() !== 'anonymous'
        ? rawPrincipal
        : null
      if (personaHandle && !v9PersonaAdmitsOrigin(personaOriginScopes, personaHandle, resolved.origin)) {
        return {
          ok: false,
          wireSent: false,
          errorCode: 'ORIGIN_NOT_IN_PERSONA_ALLOWLIST',
          message: `Persona '${personaHandle}' is not allowed on origin '${resolved.origin}'.`,
        }
      }
      const driver = resolveScopedBrowserDriverForVerify({ grant, runId: run.id, assignmentId: assignment.id })
      if (!driver) {
        return {
          ok: false,
          wireSent: false,
          errorCode: 'BROWSER_DRIVER_UNAVAILABLE',
          message: 'No scoped browser verification driver is registered for this run (Tier >= 1 ScopedBrowser required).',
        }
      }
      const timeoutMs = typeof args.timeoutMs === 'number' && Number.isFinite(args.timeoutMs)
        ? Math.max(2_000, Math.min(30_000, Math.floor(args.timeoutMs)))
        : 15_000
      const visit = await driver.open({
        url: resolved.url,
        origin: resolved.origin,
        personaHandle,
        headers: {},
        ...(typeof args.waitForSelector === 'string' && args.waitForSelector.trim() ? { waitForSelector: args.waitForSelector.trim() } : {}),
        timeoutMs,
      }, host.signal)
      metrics.probesSent += 1
      let finalOrigin = resolved.origin
      try { finalOrigin = new URL(visit.url).origin.toLowerCase() } catch { /* ignore */ }
      const executedSentinels = [...(visit.executedSentinels ?? [])]
      const expected = typeof args.expectedSentinel === 'string' ? args.expectedSentinel.trim() : ''
      const expectedSentinelMatched = expected.length > 0
        ? (executedSentinels.some(s => s.includes(expected)) || visit.html.includes(expected))
        : executedSentinels.length > 0
      return {
        ok: true,
        wireSent: true,
        url: resolved.url,
        finalUrl: visit.url,
        status: visit.status,
        ...(visit.title ? { title: redact(visit.title, secrets).slice(0, 160) } : {}),
        executedSentinels,
        expectedSentinelMatched,
        redirectedOffOrigin: finalOrigin !== resolved.origin,
        domPreview: redact(visit.html, secrets).slice(0, 600),
      }
    },
  }
}

/** Execute one of the multi-oracle tool actions (incl. `code_graph`) inside the Option 7 coordinator loop. */
export async function executeOracleToolAction(
  ctx: OracleToolDispatchContext,
  asset: CrownJewelAsset,
  action: OracleToolAction,
): Promise<string> {
  const handlers = ctx.oracleHandlers
  switch (action.tool) {
    case 'code_graph': {
      if (!handlers?.codeGraph) {
        const message = 'code_graph is not configured for this run.'
        return JSON.stringify({ ok: false, tool: 'code_graph', errorCode: 'CODE_GRAPH_UNAVAILABLE', wireSent: false, message })
      }
      const { tool: _tool, callId: _callId, ...args } = action
      return JSON.stringify(handlers.codeGraph.query(args))
    }
    case 'mint_canary': {
      if (!handlers?.mintCanary) {
        return JSON.stringify({ ok: false, tool: 'mint_canary', errorCode: 'CANARY_BROKER_UNAVAILABLE', wireSent: false, message: 'OOB canary broker is not configured for this run.' })
      }
      const principalId = (action as { readonly principalId?: unknown }).principalId, seed = action.purpose === 'victim_seed' || action.purpose === 'attacker_mutation'
      const res = await handlers.mintCanary({
        ...(action.label ? { label: action.label } : {}), ...(action.purpose ? { purpose: action.purpose } : {}), ...(action.origin ? { origin: action.origin } : {}),
        ...(typeof principalId === 'string' && principalId.trim() ? { principalId: principalId.trim() } : {}),
      })
      return JSON.stringify({
        ok: true, tool: 'mint_canary', wireSent: false, ...res,
        hint: seed && !res.httpUrl
          ? 'Tenancy canary: write `token` into a resource created AS the owning principalId (ONE create; never reuse the token in any other request), read it back as that owner, then probe as the other persona and cite the exchanges in verify_chain / verify_claim, or run every arm in one run_experiment.'
          : 'Inject `httpUrl` (or `dnsHost`) into the outbound webhook/URL/PDF sink via http_send, then call check_canary({"token":"..."}).',
      })
    }
    case 'check_canary': {
      if (!handlers?.checkCanary) {
        return JSON.stringify({ ok: false, tool: 'check_canary', errorCode: 'CANARY_BROKER_UNAVAILABLE', wireSent: false, message: 'OOB canary broker is not configured for this run.' })
      }
      const token = typeof action.token === 'string' ? action.token.trim() : ''
      if (!token) {
        return JSON.stringify({ ok: false, tool: 'check_canary', errorCode: 'INVALID_TOOL_ARGS', wireSent: false, message: 'check_canary requires a non-empty token returned by mint_canary.' })
      }
      const res = await handlers.checkCanary({ token })
      if (res.hit) ctx.onWireProgress?.()
      return JSON.stringify({ ok: true, tool: 'check_canary', wireSent: res.hit, ...res })
    }
    case 'browser_verify': {
      if (!handlers?.browserVerify) {
        return JSON.stringify({ ok: false, tool: 'browser_verify', errorCode: 'BROWSER_DRIVER_UNAVAILABLE', wireSent: false, message: 'Browser verification oracle is not configured for this run.' })
      }
      const checkUrl = normalizeTargetUrl(action, ctx.allowedOrigins)
      if (!checkUrl.ok) {
        return JSON.stringify({ ok: false, tool: 'browser_verify', errorCode: checkUrl.errorCode, wireSent: false, message: checkUrl.message })
      }
      const res = await handlers.browserVerify({
        url: checkUrl.url,
        origin: checkUrl.origin,
        ...(action.principalId ? { principalId: action.principalId } : {}),
        ...(action.waitForSelector ? { waitForSelector: action.waitForSelector } : {}),
        ...(action.expectedSentinel ? { expectedSentinel: action.expectedSentinel } : {}),
        ...(action.timeoutMs !== undefined ? { timeoutMs: action.timeoutMs } : {}),
      })
      if (res.wireSent) ctx.onWireProgress?.()
      return JSON.stringify({ tool: 'browser_verify', ...res })
    }
  }
}
