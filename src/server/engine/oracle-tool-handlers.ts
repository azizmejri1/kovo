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
import { createHash, randomUUID } from 'node:crypto'
import { findingSeverities, httpMethods, type Finding } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { resolveVerifyScriptSubmissionCap } from '../run-safety-budgets.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run } from '../store.ts'
import { executeExperimentPlan, type ExperimentPlan, type MissingFactSlot, type TranscriptAdjudicationOutcome } from '../verify/adjudicator/transcript-adjudicator.ts'
import { adjudicateScriptProofTranscript, scriptAdjudicationRejectCodes, type ScriptProofAdjudication } from '../verify/adjudicator/script-proof-adjudication.ts'
import { withReproducerPrimitives } from '../verify/script/plain-reproducer-shim.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import { agentProofAttribution, serializeCompositeProofReceiptRow } from '../verify/inline/exec-verify.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof, type AgentScriptProofResult } from '../verify/script/agent-script-proof.ts'
import { resolveScopedBrowserDriverForVerify } from '../verify/script/verify-support.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import { createCodeGraphToolSession, type CodeGraphToolAction, type CodeGraphToolSession } from './code-graph-tool.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds, replayTranscriptExchangesOf } from './finding-narrative.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from './live-adapters.ts'
import type { InvestigatorAction, Option7ConfirmedFinding } from './option7-coordinator.ts'
import { validateSynthesizedVerifyScript } from './proof-synthesizer.ts'
import { classifyV9VerifyRejection, type V9VerifyRejectCodes } from './verify-reject-telemetry.ts'
import type { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import { v9PersonaAdmitsOrigin, v9PersonaOriginScopesFromGrant } from './verify-persona-scope.ts'

// Retired arbitrary per-run script cap (`VERIFY_SCRIPT_CAP_REACHED`); only operator run budgets + identical-script loop detection apply.

export interface MintCanaryArgs {
  readonly label?: string
  readonly purpose?: string
  readonly origin?: string
}

export interface MintCanaryOutcome {
  readonly token: string
  readonly httpUrl: string
  readonly url: string
  readonly dnsHost: string
  readonly listenerActive: boolean
  readonly dnsListenerActive: boolean
  readonly synthetic: boolean
}

export interface CheckCanaryArgs {
  readonly token: string
}

export interface CheckCanaryOutcome {
  readonly token: string
  readonly found: boolean
  readonly hit: boolean
  readonly triggered: boolean
  readonly hitCount: number
  readonly hits: ReadonlyArray<{
    readonly protocol: 'http' | 'dns'
    readonly method: string
    readonly path: string
    readonly remoteIp: string
    readonly receivedAt: string
  }>
  readonly detail: Record<string, unknown> | null
}

export interface BrowserVerifyArgs {
  readonly url?: string
  readonly origin?: string
  readonly path?: string
  readonly principalId?: string
  readonly waitForSelector?: string
  readonly expectedSentinel?: string
  readonly timeoutMs?: number
}

export interface BrowserVerifyOutcome {
  readonly ok: boolean
  readonly wireSent: boolean
  readonly url?: string
  readonly finalUrl?: string
  readonly status?: number
  readonly title?: string
  readonly executedSentinels?: readonly string[]
  readonly expectedSentinelMatched?: boolean
  readonly redirectedOffOrigin?: boolean
  readonly domPreview?: string
  readonly errorCode?: string
  readonly message?: string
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
  readonly errorCode?: string
  /** Enum-safe rejection stage (same leak-free contract as `v9.option7.verify_result`); absent when confirmed. */
  readonly failedStage?: string
  /** Enum-safe rejecting component; absent when confirmed. */
  readonly rejectedBy?: string
  /** Bounded, redacted stderr snippet from the failed script attempt (never contains raw secrets). */
  readonly stderrPreview?: string
  /** Concise SDK usage hint surfaced on preflight / claims_missing / script execution rejections. */
  readonly usageHint?: string
  /** Transcript-adjudicated rejections only: typed missing evidence slots, fixed host recovery hint, adjudicator path. */
  readonly missingFacts?: readonly MissingFactSlot[]; readonly recoveryHint?: string; readonly adjudicatorPath?: TranscriptAdjudicationOutcome['adjudicatorPath']
}

const SUBMIT_SCRIPT_USAGE_HINT =
  'Export `export default async function (ctx) { ... }` (no imports) using the 5 plain brokered primitives (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`, `ctx.deriveCredential`); zero claim DSL — the host adjudicates your transcript directly from HostFactLog.'

/** Host-preflight rejections that never reach the kernel (fixed codes, never derived from script or reason text). */
const SUBMIT_PREFLIGHT_REJECT_CODES = {
  INVALID_VERIFY_SCRIPT: { failedStage: 'script_validation_failed', rejectedBy: 'host_preflight' },
  IDENTICAL_SCRIPT_LOOP: { failedStage: 'identical_script_loop', rejectedBy: 'host_loop_guard' },
} as const satisfies Record<string, V9VerifyRejectCodes>

const VALID_PERSONA_HANDLE_RE = /^[a-zA-Z0-9._:-]{1,64}$/
const SCRIPT_DIAG_HINT_REASONS: ReadonlySet<string> = new Set(['claims_missing', 'script_failed', 'invalid_result', 'receipt_unbuildable'])

function extractRedactedScriptDiagnostics(
  proof: AgentScriptProofResult,
  secrets: readonly NamedSecret[],
): { readonly stderrPreview?: string; readonly usageHint?: string } {
  const rawStderr = proof.verdict.stderrPreview?.trim()
    || proof.verdict.attempts.map(a => (typeof a.stderr === 'string' ? a.stderr.trim() : '')).filter(Boolean).join('\n')
  const stderrPreview = rawStderr ? redact(rawStderr, secrets).trim().slice(0, 400) : ''
  const rawHint = proof.verdict.usageHint?.trim()
    || (SCRIPT_DIAG_HINT_REASONS.has(proof.verdict.reason) ? SUBMIT_SCRIPT_USAGE_HINT : '')
  const usageHint = rawHint ? redact(rawHint, secrets).trim().slice(0, 320) : ''
  return { ...(stderrPreview ? { stderrPreview } : {}), ...(usageHint ? { usageHint } : {}) }
}

const toSingleScriptReceiptRow = (
  single: NonNullable<AgentScriptProofResult['receipt']>,
): ReplayProofReceiptRow => ({
  receipt: {
    vulnClass: single.receipt.vulnClass, target: single.receipt.target, exchangeIds: single.receipt.exchangeIds,
    oobEventIds: single.receipt.oobEventIds, browserTraceIds: single.receipt.browserTraceIds, claimedDelta: single.receipt.claimedDelta,
  },
  verification: {
    confirmed: single.verification.confirmed, vulnClass: single.verification.vulnClass, rule: single.verification.rule,
    reason: single.verification.reason, observed: single.verification.observed, expected: single.verification.expected,
  },
})

function buildScriptProofReplaySpec(input: {
  readonly origin: string; readonly title: string; readonly vulnClass: string; readonly severity: Finding['severity']
  readonly attribution: ReturnType<typeof agentProofAttribution>; readonly story: ReturnType<typeof composeKernelFindingNarrative>
  readonly method: string; readonly pathAndQuery: string; readonly script: string; readonly scriptSha256: string
  readonly exchangeIds: readonly string[]; readonly transcriptDigests: readonly string[]; readonly artifactId: string
  readonly transcript: ReturnType<typeof replayTranscriptExchangesOf>; readonly secrets: readonly NamedSecret[]
}): DeclarativeReplaySpec {
  const normMethod = (raw: string): typeof httpMethods[number] => {
    const up = raw.trim().toUpperCase()
    return (httpMethods as readonly string[]).includes(up) ? (up as typeof httpMethods[number]) : 'GET'
  }
  const normPath = (raw: string): string => {
    const cleaned = raw.trim()
    if (!cleaned || cleaned.startsWith('//')) return '/'
    return cleaned.startsWith('/') ? cleaned.slice(0, 2048) : `/${cleaned}`.slice(0, 2048)
  }
  const baseList = input.transcript.length > 0
    ? input.transcript.slice(0, 8)
    : [{ origin: input.origin, method: input.method, pathAndQuery: input.pathAndQuery, status: 200, personaHandle: null, sessionRole: null }]
  const paired = baseList.length >= 2 ? baseList : [baseList[0]!, baseList[0]!]
  const hasExplicitControl = paired.some(ex => ex.sessionRole === 'control')
  const hasExplicitProbe = paired.some(ex => ex.sessionRole !== 'control')
  const steps = paired.map((ex, idx) => {
    const role: 'control' | 'probe' = hasExplicitControl && hasExplicitProbe
      ? (ex.sessionRole === 'control' ? 'control' : 'probe')
      : (idx === 0 ? 'control' : 'probe')
    const pHandle = typeof ex.personaHandle === 'string' ? ex.personaHandle.trim() : ''
    const validPersona = pHandle && pHandle.toLowerCase() !== 'anon' && pHandle.toLowerCase() !== 'anonymous' && VALID_PERSONA_HANDLE_RE.test(pHandle) ? pHandle : undefined
    return {
      id: `proof_${idx + 1}`,
      role,
      description: `${normMethod(ex.method)} ${normPath(ex.pathAndQuery)} (agent script proof)`.slice(0, 400),
      ...(typeof ex.status === 'number' && ex.status >= 100 && ex.status <= 599 ? { expectedStatus: ex.status } : {}),
      request: {
        origin: ex.origin || input.origin, method: normMethod(ex.method), pathAndQuery: normPath(ex.pathAndQuery),
        followRedirects: false, ...(validPersona ? { persona: validPersona } : {}),
      },
    }
  })
  return {
    version: 1, kind: 'http_chain', spaCatchallControl: false, origin: input.origin,
    title: redact(input.title, input.secrets).slice(0, 200),
    category: input.attribution.category, cwe: input.attribution.cwe, severity: input.severity,
    severityRationale: `Confirmed by a Layer-3 kovo_verify script evaluated fail-closed by the confirmation kernel (${input.attribution.label}).`.slice(0, 800),
    impact: redact(input.story.impact, input.secrets).slice(0, 1200),
    remediation: redact(input.story.remediation, input.secrets).slice(0, 1500),
    recheckInstructions: redact(input.story.recheck, input.secrets).slice(0, 1000),
    agentScript: {
      kind: 'agent_script', runtime: 'ts', script: redact(input.script, input.secrets).slice(0, 64 * 1024),
      scriptSha256: input.scriptSha256, verdict: 'confirmed', vulnClass: input.vulnClass.slice(0, 64),
      exchangeIds: [...input.exchangeIds].slice(0, 64), transcriptDigests: input.transcriptDigests.slice(0, 4),
      receiptArtifactId: input.artifactId, confirmedAt: Date.now(),
    },
    steps,
  }
}

function persistConfirmedScriptProofFinding(input: {
  readonly host: V9LiveSeamHost; readonly run: Run; readonly assignment: Assignment
  readonly proof: AgentScriptProofResult; readonly script: string; readonly vulnClassHint?: string
  readonly reason: string; readonly approvedOrigins: readonly string[]; readonly secrets: readonly NamedSecret[]
  readonly adjudicatedReceiptRow?: ReplayProofReceiptRow
}): { readonly findingId: string; readonly origin: string; readonly method: string; readonly path: string; readonly vulnClass: string } {
  const { host, run, assignment, proof, script, approvedOrigins, secrets } = input
  const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
  const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
  const rawReceiptRow = comp ? serializeCompositeProofReceiptRow(comp, single) : (single ? toSingleScriptReceiptRow(single) : input.adjudicatedReceiptRow!)
  const transcript = replayTranscriptExchangesOf(proof)
  const termHop = comp ? (comp.receipt.hops.find(h => h.hopId === comp.receipt.terminalImpact.terminalHopId) ?? comp.receipt.hops[comp.receipt.hops.length - 1]) : null
  const termOrigin = termHop?.target.origin ?? single?.receipt.target.origin ?? input.adjudicatedReceiptRow?.receipt.target.origin ?? transcript.at(-1)?.origin ?? approvedOrigins[0] ?? run.candidates?.[0]?.origin ?? 'http://127.0.0.1'
  const termMethod = termHop?.target.method ?? single?.receipt.target.method ?? input.adjudicatedReceiptRow?.receipt.target.method ?? transcript.at(-1)?.method ?? 'POST'
  const termPath = comp?.verification.terminalEndpoint ?? termHop?.target.pathAndQuery ?? single?.receipt.target.pathAndQuery ?? input.adjudicatedReceiptRow?.receipt.target.pathAndQuery ?? transcript.at(-1)?.pathAndQuery ?? '/'
  const rawVulnClass = comp?.receipt.terminalVulnClass ?? single?.receipt.vulnClass ?? input.adjudicatedReceiptRow?.receipt.vulnClass ?? input.vulnClassHint?.trim() ?? proof.vulnClass ?? 'broken_access_control'
  const shape = kernelReceiptShape(rawReceiptRow, transcript.map(ex => ex.personaHandle))
  const vulnClass = kernelFindingVulnClass({ vulnClass: rawVulnClass, hopActors: shape.hopActors, method: termMethod, path: termPath, exchanges: transcript })
  const attribution = agentProofAttribution(vulnClass)
  const findingId = randomUUID()
  const linked = linkReceiptExchangeIds(rawReceiptRow, transcript, ex =>
    host.storage.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(ex), secrets }).id,
  )
  const receiptRow = linked.row
  const exchangeIds = [...new Set([...receiptRow.receipt.exchangeIds.filter(id => linked.persistedIds.includes(id)), ...linked.persistedIds])].slice(0, 16)
  const story = composeKernelFindingNarrative({ vulnClass, attribution, method: termMethod, path: termPath, ...shape, exchanges: transcript })
  const artifact = host.storage.addArtifact(
    run, assignment, 'replay', `v10 script-verified · ${termMethod.toUpperCase()} ${termPath}`,
    JSON.stringify({ vulnClass, origin: termOrigin, method: termMethod, path: termPath, receipt: receiptRow, exchangeIds, kernelReason: input.reason }, null, 2),
    `v10-script-verify:${findingId}`, secrets,
  )
  const scriptSha256 = createHash('sha256').update(script).digest('hex')
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts', scriptSha256,
    artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now(),
  }
  const origins = [...new Set([termOrigin, ...(comp?.receipt.hops.map(h => h.target.origin).filter(Boolean) ?? [])])]
  const rawSev = (proof.severity ?? '').trim().toLowerCase()
  const severity: Finding['severity'] = (findingSeverities as readonly string[]).includes(rawSev)
    ? (rawSev as Finding['severity'])
    : (comp || ['POST', 'PUT', 'PATCH', 'DELETE'].includes(termMethod.toUpperCase()) ? 'high' : 'medium')
  const replaySpec = buildScriptProofReplaySpec({
    origin: termOrigin, title: story.title, vulnClass, severity, attribution, story, method: termMethod,
    pathAndQuery: termPath, script, scriptSha256, exchangeIds, transcriptDigests: proof.transcriptDigests,
    artifactId: artifact.id, transcript, secrets,
  })
  const specRow = host.storage.createReplaySpec(run, assignment, findingId, replaySpec, origins, {
    initialAttemptCount: 1, verifiedInline: true, proof: proofRecord,
  })
  const asset = run.candidates?.find(c => c.origin.toLowerCase() === termOrigin.toLowerCase())
    ?? run.candidates?.find(c => run.approved?.includes(c.id))
    ?? run.candidates?.[0]
  const assetId = asset?.id ?? assignment.assetId ?? run.approved?.[0] ?? 'asset_script_proof'
  const finding: Finding = {
    id: findingId, origin: termOrigin, title: story.title, status: 'confirmed', severity,
    reason: redact(story.reason, secrets), remediation: redact(story.remediation, secrets),
    impact: redact(story.impact, secrets), recheck: redact(story.recheck, secrets),
    category: attribution.category, cwe: attribution.cwe, confidence: 'high',
    verification: story.verification, verificationTier: 'runtime_confirmed',
    findingKind: comp && comp.receipt.hops.length >= 2 ? 'multi_step_chain' : undefined,
    replaySpecId: specRow.id, exchangeIds, evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  const persisted = host.storage.upsertChainFinding(run, assetId, finding, specRow.id, origins)
  return { findingId: persisted?.id ?? findingId, origin: termOrigin, method: termMethod.toUpperCase(), path: termPath, vulnClass }
}

export interface VerifyScriptSubmissionBudget {
  readonly cap: number
  readonly used: number
  readonly remaining: number
  readonly source: 'operator_run_budget'
}

export type SubmitVerifyScriptHandler = ((args: SubmitVerifyScriptArgs) => Promise<SubmitVerifyScriptOutcome>) & {
  readonly getScriptBudget?: () => VerifyScriptSubmissionBudget
}

export interface Option7OracleHandlers {
  readonly mintCanary?: (args: MintCanaryArgs) => Promise<MintCanaryOutcome>
  readonly checkCanary?: (args: CheckCanaryArgs) => Promise<CheckCanaryOutcome>
  readonly browserVerify?: (args: BrowserVerifyArgs) => Promise<BrowserVerifyOutcome>
  readonly submitVerifyScript?: SubmitVerifyScriptHandler
  readonly getVerifyScriptBudget?: () => VerifyScriptSubmissionBudget
  readonly runExperimentPlan?: (plan: ExperimentPlan) => Promise<TranscriptAdjudicationOutcome>
  /** Run-scoped `code_graph` session (bound to the run's repo root; `dispose()` releases its cached index). */
  readonly codeGraph?: CodeGraphToolSession
}

export type OracleToolAction =
  | Extract<InvestigatorAction, { tool: 'mint_canary' | 'check_canary' | 'browser_verify' | 'submit_verify_script' }>
  | CodeGraphToolAction

export interface OracleToolDispatchContext {
  readonly allowedOrigins: readonly string[]
  readonly oracleHandlers?: Option7OracleHandlers | null
  readonly confirmed: Option7ConfirmedFinding[]
  readonly confirmedEndpoints?: ConfirmedEndpointLedger
  readonly notes: string[]
  readonly onWireProgress?: () => void
}

const ORACLE_TOOLS: ReadonlySet<string> = new Set([
  'mint_canary',
  'check_canary',
  'browser_verify',
  'submit_verify_script',
  'code_graph',
])

export function isOracleToolAction(action: { readonly tool: string }): action is OracleToolAction {
  return typeof action === 'object' && action !== null && ORACLE_TOOLS.has(action.tool)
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

function buildLiveExperimentRunner(deps: {
  readonly host: V9LiveSeamHost
  readonly run: Run
  readonly assignment: Assignment
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
}): (plan: ExperimentPlan) => Promise<TranscriptAdjudicationOutcome> {
  const { host, run, assignment, grant, secrets, metrics } = deps
  return (plan: ExperimentPlan) => executeExperimentPlan({
    plan: {
      ...plan,
      ...(deps.hostMintLedger && !plan.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}),
      ...(deps.hostRolePremises && !plan.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
    },
    personas: grant.personas ?? new Map(),
    credentialProvenance: deps.credentialProvenance ?? null,
    transport: {
      async sendHttp(arm) {
        const p = arm.principalId && arm.principalId !== 'anon' && grant.personas?.has(arm.principalId) ? arm.principalId : undefined
        const res = await host.broker.executeHttp({
          origin: arm.origin,
          method: arm.method.toUpperCase() as typeof httpMethods[number],
          pathAndQuery: arm.path,
          headers: { ...(arm.headers ?? {}) },
          ...(arm.body !== undefined ? { body: arm.body } : {}),
          ...(p ? { persona: p } : {}),
          runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, secrets,
        }, grant, host.signal)
        metrics.probesSent += 1
        const saved = host.storage.recordExchange({
          runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
          origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins,
          method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: res.personaHandle ?? p ?? null,
          status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders,
          body: res.body, durationMs: res.durationMs, secrets,
        })
        return { exchangeId: saved.id, status: res.status, headers: res.respHeaders, body: res.body }
      },
    },
  })
}

/** Build the live host-backed oracle tool handlers wired to `host.canaryBroker`, scoped browser, and `runAgentScriptProof`. */
export function createV9LiveOracleHandlers(deps: {
  readonly host: V9LiveSeamHost
  readonly run: Run
  readonly assignment: Assignment
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly approvedOrigins: readonly string[]
  readonly verifyBackend: WorkerBackend | null
  /** Jailed white-box repo root for `code_graph`; absent/null makes `code_graph` fail closed with `REPO_ROOT_UNAVAILABLE`. */
  readonly repoRoot?: string | null
  /** Optional host-minted canary ledger + role premises + derived credential provenance for transcript adjudication. */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  /** Optional explicit USD budget override (kept for call-site compatibility; operator run budget applies). */
  readonly budgetUsd?: number
  /** Optional env map (kept for call-site compatibility). */
  readonly env?: Readonly<Record<string, string | undefined>>
}): Option7OracleHandlers {
  const { host, run, assignment, grant, secrets, metrics, approvedOrigins, verifyBackend } = deps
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
      // Every rejection carries enum-only `failedStage` / `rejectedBy` codes; reason text stays redacted and is never a code source.
      const emit = (
        confirmed: boolean,
        reason: string,
        composite: boolean,
        codes: V9VerifyRejectCodes | null,
        errorCode: string | null = null,
        findingId: string | null = null,
        extraDetail?: Record<string, unknown>,
      ): void => {
        try {
          host.storage.event(run.id, 'v9.option7.submit_verify_script', `submit_verify_script ${confirmed ? 'confirmed' : 'rejected'}: ${reason}`, {
            assignmentId: assignment.id, leadId: args.leadId ?? null, vulnClass: args.vulnClass ?? null, confirmed, composite, reason,
            ...(findingId ? { findingId } : {}), ...(codes ?? {}), ...(errorCode ? { errorCode } : {}), ...(extraDetail ?? {}),
          })
        } catch { /* ignore if closed */ }
      }
      const reject = (
        errorCode: string | null,
        rawReason: string,
        codes: V9VerifyRejectCodes,
        diag?: { readonly stderrPreview?: string; readonly usageHint?: string },
        extraDetail?: Record<string, unknown>,
        adj?: ScriptProofAdjudication | null,
      ): SubmitVerifyScriptOutcome => {
        const reason = redact(rawReason, secrets).slice(0, 240)
        // Event detail gets enum values only (never hint prose); adjudicated transcripts never surface the legacy claim-DSL hint.
        const missingFacts: MissingFactSlot[] = adj?.missingFact ? [adj.missingFact] : [], usageHint = adj ? (adj.recoveryHint ?? SUBMIT_SCRIPT_USAGE_HINT) : diag?.usageHint
        emit(false, reason, false, codes, errorCode, null, { ...(extraDetail ?? {}), ...(adj ? { adjudicationTrigger: adj.trigger, adjudicatorPath: adj.adjudicatorPath, missingFacts } : {}) })
        return {
          confirmed: false, reason, ...(errorCode ? { errorCode } : {}), ...codes,
          ...(diag?.stderrPreview ? { stderrPreview: diag.stderrPreview } : {}),
          ...(usageHint ? { usageHint } : {}),
          ...(adj ? { missingFacts, adjudicatorPath: adj.adjudicatorPath, ...(adj.recoveryHint ? { recoveryHint: adj.recoveryHint } : {}) } : {}),
        }
      }
      const check = validateSynthesizedVerifyScript(args.script)
      if (!check.ok) {
        return reject('INVALID_VERIFY_SCRIPT', check.reason ?? 'invalid script', SUBMIT_PREFLIGHT_REJECT_CODES.INVALID_VERIFY_SCRIPT, { usageHint: SUBMIT_SCRIPT_USAGE_HINT })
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
      const executedScript = withReproducerPrimitives(trimmedScript)
      try {
        const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
        const proof = await runAgentScriptProof({
          script: executedScript,
          runtime: 'ts',
          title,
          broker: host.broker,
          grant,
          backend: verifyBackend,
          runId: run.id,
          assignmentId: assignment.id,
          targetOrigins: approvedOrigins,
          signal: host.signal,
          canaryBroker: host.canaryBroker,
          capabilityVault: custody.vault,
          ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
        })
        const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        let confirmed = Boolean(proof.verdict.confirmed && (comp || single))
        let rawReason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason ?? 'kernel rejected script'
        let adjudicatedReceiptRow: ReplayProofReceiptRow | undefined
        // One authoritative seam: claim-less (plain 5-primitive) transcripts and single-boundary composite
        // `edge_binding` rejections are judged by the HostTranscriptAdjudicator over the HMAC-signed host transcript.
        const adj = confirmed ? null : adjudicateScriptProofTranscript({
          proof, runId: run.id, personas: grant.personas ?? new Map(),
          ...(args.vulnClass ? { vulnClassHint: args.vulnClass } : {}),
          ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}),
          ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
          credentialProvenance: deps.credentialProvenance ?? null,
        })
        if (adj) rawReason = adj.reason
        if (adj?.confirmed && adj.receiptRow) { confirmed = true; adjudicatedReceiptRow = adj.receiptRow }
        if (!confirmed) {
          rejectedScriptDigests.add(scriptLoopKey)
          const codes = adj ? scriptAdjudicationRejectCodes(adj) : classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: proof.verdict.reason, kernelRejectedBy: proof.verdict.rejectedBy })
          return reject(null, rawReason, codes, extractRedactedScriptDiagnostics(proof, secrets), undefined, adj)
        }
        const reason = redact(rawReason, secrets).slice(0, 240)
        const persisted = persistConfirmedScriptProofFinding({
          host, run, assignment, proof, script: executedScript,
          ...(args.vulnClass ? { vulnClassHint: args.vulnClass } : {}),
          ...(adjudicatedReceiptRow ? { adjudicatedReceiptRow } : {}),
          reason, approvedOrigins, secrets,
        })
        metrics.confirmedPersisted += 1
        emit(true, reason, Boolean(comp), null, null, persisted.findingId)
        return { confirmed, reason, composite: Boolean(comp), findingId: persisted.findingId, origin: persisted.origin, method: persisted.method, path: persisted.path, vulnClass: persisted.vulnClass }
      } catch (err) {
        if (err instanceof BudgetExceededError || host.signal.aborted) throw err
        rejectedScriptDigests.add(scriptLoopKey)
        const rawMsg = err instanceof Error ? err.message : String(err)
        return reject('VERIFY_SCRIPT_ERROR', rawMsg, classifyV9VerifyRejection({ gap: 'v9_kernel_script_error' }), {
          stderrPreview: redact(rawMsg, secrets).slice(0, 400),
          usageHint: SUBMIT_SCRIPT_USAGE_HINT,
        })
      }
    },
    { getScriptBudget },
  )

  return {
    codeGraph: createCodeGraphToolSession({ repoRoot: deps.repoRoot ?? null }),
    getVerifyScriptBudget: getScriptBudget,
    submitVerifyScript,
    runExperimentPlan: buildLiveExperimentRunner(deps),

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
      const res = await handlers.mintCanary({
        ...(action.label ? { label: action.label } : {}),
        ...(action.purpose ? { purpose: action.purpose } : {}),
        ...(action.origin ? { origin: action.origin } : {}),
      })
      return JSON.stringify({
        ok: true,
        tool: 'mint_canary',
        wireSent: false,
        ...res,
        hint: 'Inject `httpUrl` (or `dnsHost`) into the outbound webhook/URL/PDF sink via http_send, then call check_canary({"token":"..."}).',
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
    case 'submit_verify_script': {
      if (!handlers?.submitVerifyScript) {
        return JSON.stringify({ ok: false, tool: 'submit_verify_script', confirmed: false, errorCode: 'VERIFY_BACKEND_UNAVAILABLE', ...classifyV9VerifyRejection({ gap: 'v9_no_verify_backend' }), wireSent: false, message: 'Script verification oracle is not configured for this run.' })
      }
      const check = validateSynthesizedVerifyScript(action.script)
      if (!check.ok) {
        return JSON.stringify({ ok: false, tool: 'submit_verify_script', confirmed: false, errorCode: 'INVALID_VERIFY_SCRIPT', ...SUBMIT_PREFLIGHT_REJECT_CODES.INVALID_VERIFY_SCRIPT, usageHint: SUBMIT_SCRIPT_USAGE_HINT, wireSent: false, message: check.reason })
      }
      const res = await handlers.submitVerifyScript({
        script: action.script,
        ...(action.title ? { title: action.title } : {}),
        ...(action.vulnClass ? { vulnClass: action.vulnClass } : {}),
        ...(action.leadId ? { leadId: action.leadId } : {}),
        ...(action.timeoutMs !== undefined ? { timeoutMs: action.timeoutMs } : {}),
      })
      ctx.onWireProgress?.()
      if (res.confirmed) {
        const findingId = res.findingId ?? `v10_script_${ctx.confirmed.length + 1}`
        const origin = res.origin ?? asset.origins[0] ?? ctx.allowedOrigins[0] ?? 'http://127.0.0.1'
        const method = (res.method ?? asset.routes[0]?.method ?? 'POST').toUpperCase()
        const path = res.path ?? asset.routes[0]?.pathTemplate ?? '/'
        const invariantKind = asset.invariants[0]?.kind ?? 'input_execution_safety'
        ctx.confirmed.push({
          findingId,
          assetId: asset.assetId,
          invariantKind,
          principalId: 'script',
          draftId: action.leadId ?? findingId,
          summary: `Kernel-confirmed verification script on ${asset.assetId}: ${res.reason}`,
          terminal: { origin, method, path, impactTier: 'verified_script_proof' },
          verifierReason: res.reason,
        })
        ctx.confirmedEndpoints?.record({ findingId, origin, method, path, vulnClass: res.vulnClass ?? action.vulnClass, invariantKind, source: 'submit_verify_script' })
      }
      return JSON.stringify({ ok: true, tool: 'submit_verify_script', wireSent: true, ...res })
    }
  }
}
