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
import { adjudicateTranscriptWithChoreography, executeExperimentPlan, isV11ControlChoreographyEnabled, mergePathAndQuery, type ExperimentBrokerTransport, type ExperimentPlan, type MissingFactSlot, type TranscriptAdjudicationOutcome, type V11OracleClaim } from '../verify/adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { adjudicateScriptProofTranscript, scriptAdjudicationRejectCodes, type ScriptProofAdjudication } from '../verify/adjudicator/script-proof-adjudication.ts'
import { withReproducerPrimitives } from '../verify/script/plain-reproducer-shim.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { bindHostMintsFromRecordedExchanges, bindHostMintsFromSignedTranscript, type HostCanaryMintRecord, type IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import { agentProofAttribution, serializeCompositeProofReceiptRow } from '../verify/inline/exec-verify.ts'
import { buildCompositeVerifyOptionsFromGrant, runAgentScriptProof, type AgentScriptProofResult } from '../verify/script/agent-script-proof.ts'
import { resolveScopedBrowserDriverForVerify } from '../verify/script/verify-support.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import { createCodeGraphToolSession, type CodeGraphToolAction, type CodeGraphToolSession } from './code-graph-tool.ts'
import { judgeLiveKernelConfirm, liveClaimOpId, liveKisSink, type LiveConfirmVetoSeam, type LiveKernelConfirmInput } from './live-confirm-veto.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds, replayTranscriptExchangesOf, type ReplayTranscriptExchange } from './finding-narrative.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from './live-adapters.ts'
import type { InvestigatorAction, Option7ConfirmedFinding } from './option7-coordinator.ts'
import type { ProveHypothesisHost } from './option7-prove-hypothesis.ts'
import { validateSynthesizedVerifyScript } from './proof-synthesizer.ts'
import { classifyV9VerifyRejection, type V9VerifyRejectCodes } from './verify-reject-telemetry.ts'
import type { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import { v9PersonaAdmitsOrigin, v9PersonaOriginScopesFromGrant } from './verify-persona-scope.ts'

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
  readonly method: string; readonly pathAndQuery: string; readonly script: string | null; readonly scriptSha256: string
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
    ...(input.script !== null ? { agentScript: { // host-adjudicated claims/experiments have no reproducer: their steps replay the cited host exchanges
      kind: 'agent_script' as const, runtime: 'ts' as const, script: redact(input.script, input.secrets).slice(0, 64 * 1024),
      scriptSha256: input.scriptSha256, verdict: 'confirmed' as const, vulnClass: input.vulnClass.slice(0, 64),
      exchangeIds: [...input.exchangeIds].slice(0, 64), transcriptDigests: input.transcriptDigests.slice(0, 4),
      receiptArtifactId: input.artifactId, confirmedAt: Date.now(),
    } } : {}),
    steps,
  }
}

async function persistConfirmedScriptProofFinding(input: {
  readonly host: V9LiveSeamHost; readonly run: Run; readonly assignment: Assignment
  /** Absent for host-adjudicated `verify_claim` / `run_experiment` verdicts: `adjudicatedReceiptRow` cites already-persisted broker exchanges described by `hostSteps`. */
  readonly proof?: AgentScriptProofResult; readonly script: string | null; readonly vulnClassHint?: string; readonly hostSteps?: readonly ReplayTranscriptExchange[]
  readonly reason: string; readonly approvedOrigins: readonly string[]; readonly secrets: readonly NamedSecret[]
  readonly adjudicatedReceiptRow?: ReplayProofReceiptRow
  /** C4-P2 Lane J2 confirm-veto judge (shadow by default: telemetry only; `on` persists a verified veto as `needs_review`). */ readonly veto?: Pick<LiveKernelConfirmInput, 'oracleId' | 'recorded' | 'personas' | 'hostMintLedger'> & { readonly seam?: LiveConfirmVetoSeam | null }
}): Promise<{ readonly findingId: string; readonly origin: string; readonly method: string; readonly path: string; readonly vulnClass: string }> {
  const { host, run, assignment, proof, script, approvedOrigins, secrets } = input
  const comp = proof?.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
  const single = proof?.receipt?.verification.confirmed === true ? proof.receipt : null
  const rawReceiptRow = comp ? serializeCompositeProofReceiptRow(comp, single) : (single ? toSingleScriptReceiptRow(single) : input.adjudicatedReceiptRow!)
  const transcript = proof ? replayTranscriptExchangesOf(proof) : [...(input.hostSteps ?? [])]
  const termHop = comp ? (comp.receipt.hops.find(h => h.hopId === comp.receipt.terminalImpact.terminalHopId) ?? comp.receipt.hops[comp.receipt.hops.length - 1]) : null
  const termOrigin = termHop?.target.origin ?? single?.receipt.target.origin ?? input.adjudicatedReceiptRow?.receipt.target.origin ?? transcript.at(-1)?.origin ?? approvedOrigins[0] ?? run.candidates?.[0]?.origin ?? 'http://127.0.0.1'
  const termMethod = termHop?.target.method ?? single?.receipt.target.method ?? input.adjudicatedReceiptRow?.receipt.target.method ?? transcript.at(-1)?.method ?? 'POST'
  const termPath = comp?.verification.terminalEndpoint ?? termHop?.target.pathAndQuery ?? single?.receipt.target.pathAndQuery ?? input.adjudicatedReceiptRow?.receipt.target.pathAndQuery ?? transcript.at(-1)?.pathAndQuery ?? '/'
  const rawVulnClass = comp?.receipt.terminalVulnClass ?? single?.receipt.vulnClass ?? input.adjudicatedReceiptRow?.receipt.vulnClass ?? input.vulnClassHint?.trim() ?? proof?.vulnClass ?? 'broken_access_control'
  const shape = kernelReceiptShape(rawReceiptRow, transcript.map(ex => ex.personaHandle))
  const vulnClass = kernelFindingVulnClass({ vulnClass: rawVulnClass, hopActors: shape.hopActors, method: termMethod, path: termPath, exchanges: transcript })
  const attribution = agentProofAttribution(vulnClass)
  const findingId = randomUUID(), veto = await judgeLiveKernelConfirm(input.veto?.seam, { ...input.veto, storage: host.storage, runId: run.id, assignmentId: assignment.id, findingId, receiptRow: rawReceiptRow, vulnClass, entries: proof?.hostTranscript?.entries ?? null })
  const linked = linkReceiptExchangeIds(rawReceiptRow, proof ? transcript : [], ex =>
    host.storage.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(ex), secrets }).id,
  )
  const receiptRow = linked.row
  const exchangeIds = [...new Set([...receiptRow.receipt.exchangeIds.filter(id => !proof || linked.persistedIds.includes(id)), ...linked.persistedIds])].slice(0, 16)
  const story = composeKernelFindingNarrative({ vulnClass, attribution, method: termMethod, path: termPath, ...shape, exchanges: transcript })
  const artifact = host.storage.addArtifact(
    run, assignment, 'replay', `v10 script-verified · ${termMethod.toUpperCase()} ${termPath}`,
    JSON.stringify({ vulnClass, origin: termOrigin, method: termMethod, path: termPath, receipt: receiptRow, exchangeIds, kernelReason: input.reason }, null, 2),
    `v10-script-verify:${findingId}`, secrets,
  )
  const scriptSha256 = createHash('sha256').update(script ?? `// host adjudicator: ${receiptRow.verification.rule}`).digest('hex')
  const proofRecord: AgentScriptProofRecord = {
    replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts', scriptSha256,
    artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now(),
  }
  const origins = [...new Set([termOrigin, ...(comp?.receipt.hops.map(h => h.target.origin).filter(Boolean) ?? [])])]
  const rawSev = (proof?.severity ?? '').trim().toLowerCase()
  const severity: Finding['severity'] = (findingSeverities as readonly string[]).includes(rawSev)
    ? (rawSev as Finding['severity'])
    : (comp || ['POST', 'PUT', 'PATCH', 'DELETE'].includes(termMethod.toUpperCase()) ? 'high' : 'medium')
  const replaySpec = buildScriptProofReplaySpec({
    origin: termOrigin, title: story.title, vulnClass, severity, attribution, story, method: termMethod,
    pathAndQuery: termPath, script, scriptSha256, exchangeIds, transcriptDigests: proof?.transcriptDigests ?? [],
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
    id: findingId, origin: termOrigin, title: story.title, status: veto?.statusAfter === 'needs_review' ? 'needs_review' : 'confirmed', severity,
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

export interface VerifyScriptSubmissionBudget { readonly cap: number; readonly used: number; readonly remaining: number; readonly source: 'operator_run_budget' }

/** One host-adjudicated `verify_claim` / `run_experiment` verdict: enum-safe codes + typed `missingFact`; persisted as a finding when confirmed. */
export interface HostAdjudicatedToolOutcome {
  readonly confirmed: boolean; readonly reason: string; readonly oracleId: string; readonly adjudicatorPath: string; readonly vulnClass: string
  readonly rejectedBy: string | null; readonly missingFact: MissingFactSlot | null; readonly recoveryHint?: string; readonly exchangeIds: readonly string[]
  readonly replayVerifiedCount?: number; readonly findingId?: string; readonly origin?: string; readonly method?: string; readonly path?: string
}
/** `run_experiment` plan: the shared declarative `ExperimentPlan` plus the host-minted canary it exercises (must be an UNBOUND host ledger mint). */
export type RunExperimentPlan = ExperimentPlan & { readonly canary?: string }
export type SubmitVerifyScriptHandler = ((args: SubmitVerifyScriptArgs) => Promise<SubmitVerifyScriptOutcome>) & {
  readonly getScriptBudget?: () => VerifyScriptSubmissionBudget
  /** Host-bound (ledger / role premises / provenance / personas) v11 claim adjudicator over an explicit host-recorded transcript. */
  readonly adjudicateClaim?: (claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string) => Promise<HostAdjudicatedToolOutcome>
  /** `verify_claim` seam: `adjudicateClaim` bound to the run's LIVE host-recorded transcript by `withRecordedTranscriptAdjudication`. */
  readonly verifyClaim?: (claim: V11OracleClaim, vulnClassHint?: string) => Promise<HostAdjudicatedToolOutcome>
}

/** `verify_claim` oracle ids: K1 `tenancy_canary` routes to the direct-oracle `verify_chain` seam; the rest are explicit v11 claims. */
export const VERIFY_CLAIM_ORACLES = ['tenancy_canary', 'field_scope_rls', 'intra_tenant_rbac_bfla', 'capability_lattice', 'identity_binding', 'anti_abuse_parity', 'flow_canary'] as const
export type VerifyClaimOracle = typeof VERIFY_CLAIM_ORACLES[number]
const V11_CLAIM_REQUIRED_ARGS: Readonly<Record<Exclude<VerifyClaimOracle, 'tenancy_canary'>, readonly string[]>> = {
  field_scope_rls: ['canary', 'objectId', 'fieldPath', 'privilegedExchangeId', 'witnessExchangeId'], intra_tenant_rbac_bfla: ['probeExchangeId'],
  capability_lattice: ['probeExchangeId', 'capabilityUnlockBeforeExchangeId', 'capabilityUnlockAfterExchangeId'],
  identity_binding: ['canary', 'attackerPrincipal', 'victimPrincipal', 'bindingExchangeId', 'selfReadExchangeId'], anti_abuse_parity: ['invalidBurstExchangeIds', 'validControlExchangeId'],
  flow_canary: ['canary', 'seedExchangeId', 'probeExchangeId', 'anonControlExchangeId'],
}
const RBAC_OPTIONAL_ID_ARGS = ['privilegedControlExchangeId', 'beforeReadExchangeId', 'afterReadExchangeId', 'capabilityUnlockBeforeExchangeId', 'capabilityUnlockAfterExchangeId'] as const
/** Build a typed v11 claim from flat `verify_claim` args; every cited exchange id is resolved to its host id (unknown ids fail closed, never guessed). */
export function buildV11ClaimFromArgs(args: Readonly<Record<string, unknown>>, resolveId: (id: string) => string | null): { readonly ok: true; readonly claim: V11OracleClaim } | { readonly ok: false; readonly errorCode: 'INVALID_TOOL_ARGS' | 'UNKNOWN_EXCHANGE_ID'; readonly missing: readonly string[] } {
  const str = (k: string): string | undefined => { const v = args[k]; return typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined }
  const list = (k: string): string[] => Array.isArray(args[k]) ? (args[k] as unknown[]).filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()) : []
  const oracle = str('oracle') as Exclude<VerifyClaimOracle, 'tenancy_canary'> | undefined, required = oracle ? V11_CLAIM_REQUIRED_ARGS[oracle] : undefined
  if (!oracle || !required) return { ok: false, errorCode: 'INVALID_TOOL_ARGS', missing: ['oracle'] }
  const missing = required.filter(k => (k.endsWith('Ids') ? list(k).length === 0 : str(k) === undefined))
  if (missing.length > 0) return { ok: false, errorCode: 'INVALID_TOOL_ARGS', missing }
  const unknown: string[] = [], id = (raw: string): string => { const r = resolveId(raw); if (r === null) unknown.push(raw); return r ?? raw }
  const one = (k: string): string | undefined => { const raw = str(k); return raw === undefined ? undefined : id(raw) }, ids = (k: string): string[] => list(k).map(id)
  const opt = (k: string, v: string | readonly string[] | undefined): Record<string, string | readonly string[]> => (v === undefined || (Array.isArray(v) && v.length === 0) ? {} : { [k]: v })
  const claim: V11OracleClaim = oracle === 'field_scope_rls' ? { oracle, canary: str('canary')!, objectId: str('objectId')!, fieldPath: str('fieldPath')!, privilegedExchangeId: one('privilegedExchangeId')!, witnessExchangeId: one('witnessExchangeId')! }
    : oracle === 'identity_binding' ? { oracle, canary: str('canary')!, attackerPrincipal: str('attackerPrincipal')!, victimPrincipal: str('victimPrincipal')!, bindingExchangeId: one('bindingExchangeId')!, selfReadExchangeId: one('selfReadExchangeId')!, ...opt('victimIdentifiers', list('victimIdentifiers')) }
    : oracle === 'anti_abuse_parity' ? { oracle, invalidBurstExchangeIds: ids('invalidBurstExchangeIds'), validControlExchangeId: one('validControlExchangeId')! }
    : oracle === 'flow_canary' ? { oracle, canary: str('canary')!, seedExchangeId: one('seedExchangeId')!, probeExchangeId: one('probeExchangeId')!, anonControlExchangeId: one('anonControlExchangeId')! }
    : { oracle: 'intra_tenant_rbac', probeExchangeId: one('probeExchangeId')!, ...Object.assign({}, ...RBAC_OPTIONAL_ID_ARGS.map(k => opt(k, one(k)))), ...opt('controlExchangeIds', ids('controlExchangeIds')), ...opt('anonExchangeIds', ids('anonExchangeIds')), ...opt('targetTenant', str('targetTenant')), ...opt('readbackMarker', str('readbackMarker')), ...opt('readbackField', str('readbackField')) }
  return unknown.length > 0 ? { ok: false, errorCode: 'UNKNOWN_EXCHANGE_ID', missing: [...new Set(unknown)] } : { ok: true, claim }
}

export interface Option7OracleHandlers {
  readonly mintCanary?: (args: MintCanaryArgs) => Promise<MintCanaryOutcome>
  readonly checkCanary?: (args: CheckCanaryArgs) => Promise<CheckCanaryOutcome>
  readonly browserVerify?: (args: BrowserVerifyArgs) => Promise<BrowserVerifyOutcome>
  readonly submitVerifyScript?: SubmitVerifyScriptHandler
  readonly getVerifyScriptBudget?: () => VerifyScriptSubmissionBudget
  /** `run_experiment`: host-executed multi-arm plan (fresh per-persona credentials + CSRF binding), adjudicated, clean-replayed and persisted. */
  readonly runExperimentPlan?: (plan: RunExperimentPlan) => Promise<HostAdjudicatedToolOutcome>
  /** Run-scoped `code_graph` session (bound to the run's repo root; `dispose()` releases its cached index). */
  readonly codeGraph?: CodeGraphToolSession
  /** C11 `prove_hypothesis` seam: injected Proof Compiler runner + run-scoped `RunEntityFactory` (absent => typed `PROVE_HYPOTHESIS_UNAVAILABLE`). */
  readonly proveHypothesis?: ProveHypothesisHost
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

const ORACLE_TOOLS: ReadonlySet<string> = new Set(['mint_canary', 'check_canary', 'browser_verify', 'submit_verify_script', 'code_graph'])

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

/** Shared `run_experiment` / `verify_claim` choreography broker: every arm is a fresh brokered request as its persona (host credentials + CSRF bound), persisted and captured as a replay step. */
function buildLiveExperimentTransport(deps: {
  readonly host: V9LiveSeamHost; readonly run: Run; readonly assignment: Assignment; readonly grant: Grant; readonly secrets: readonly NamedSecret[]; readonly metrics: V9LiveMetrics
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
        const saved = host.storage.recordExchange({
          runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
          origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins,
          method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: res.personaHandle ?? p ?? null,
          status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders,
          body: res.body, durationMs: res.durationMs, secrets,
        })
        steps.push({ exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, status: res.status, personaHandle: res.personaHandle ?? p ?? null, sessionRole: EXPERIMENT_CONTROL_ROLES.has(arm.role) ? 'control' : 'probe' })
        recorded?.push({ exchangeId: saved.id, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, ...(p ? { persona: p } : {}), ...(arm.body !== undefined ? { requestBody: arm.body } : {}), status: res.status, timestampMs: Date.now() })
        return { exchangeId: saved.id, status: res.status, headers: res.respHeaders, body: res.body }
      },
  })
}
const EXPERIMENT_CONTROL_ROLES: ReadonlySet<string> = new Set(['anon_control', 'denied_control', 'privileged_control', 'before_readback', 'after_readback', 'attacker_baseline'])
const toHostStep = (ex: RecordedRequestExchange, probeId: string | undefined): ReplayTranscriptExchange => ({ exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, status: ex.status, personaHandle: ex.persona ?? null, sessionRole: ex.exchangeId === probeId ? 'probe' : 'control' })
/** `run_experiment` runner + `verify_claim` adjudicator sharing ONE host choreography seam (same live broker sender, same v11 env gate). */
function buildLiveExperimentRunner(deps: Parameters<typeof buildLiveExperimentTransport>[0] & { readonly hostMintLedger?: HostCanaryMintRecord[]; readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly credentialProvenance?: CredentialProvenanceStore | null }) {
  const brokerFor = buildLiveExperimentTransport(deps), personas = deps.grant.personas ?? new Map(), credentialProvenance = deps.credentialProvenance ?? null
  const hostHints = { ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}), ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}) }
  return {
    runExperiment: (plan: ExperimentPlan, steps: ReplayTranscriptExchange[], recorded: RecordedRequestExchange[]): Promise<TranscriptAdjudicationOutcome> => executeExperimentPlan({ plan: { ...hostHints, ...plan }, personas, credentialProvenance, transport: brokerFor(steps, recorded), kisSink: liveKisSink(deps.host.storage, deps.run.id) }),
    async adjudicateLiveClaim(claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string): Promise<{ readonly out: TranscriptAdjudicationOutcome; readonly hostSteps: ReplayTranscriptExchange[]; readonly recorded: readonly RecordedRequestExchange[] }> { // LIVE transcript; choreographed controls are brokered, persisted + cited like arms
      bindHostMintsFromRecordedExchanges(deps.hostMintLedger, recorded, personas)
      const choreoRecorded: RecordedRequestExchange[] = [], broker = brokerFor([], choreoRecorded)
      const out = await adjudicateTranscriptWithChoreography({ v11Claim: claim, recordedExchanges: recorded, personas, kisSink: liveKisSink(deps.host.storage, deps.run.id, liveClaimOpId(claim, recorded)), ...(vulnClassHint ? { vulnClassHint } : {}), ...hostHints, credentialProvenance, ...(isV11ControlChoreographyEnabled() ? { sendAsPersona: (persona, req) => broker.sendHttp({ ...req, principalId: persona }) } : {}) })
      const all = [...recorded, ...choreoRecorded], cited = all.filter(ex => out.exchangeIds.includes(ex.exchangeId))
      const probeId = out.receiptRow ? cited.findLast(ex => ex.pathAndQuery === out.receiptRow!.receipt.target.pathAndQuery)?.exchangeId : undefined
      return { out, hostSteps: cited.map(ex => toHostStep(ex, probeId)), recorded: all }
    },
  }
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
  /** Optional SHARED run host-minted canary ledger (bound in place by `bindHostMintsFromRecordedExchanges`) + role premises + derived credential provenance for transcript adjudication. */
  readonly hostMintLedger?: HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  /** C4-P2 confirm-veto judge seam (`KOVO_VETO_JUDGE`, default `shadow`); absent => judge records `skipped: no_llm`. */ readonly confirmVeto?: LiveConfirmVetoSeam | null
  /** Optional explicit USD budget override (kept for call-site compatibility; operator run budget applies). */
  readonly budgetUsd?: number
  /** Optional env map (kept for call-site compatibility). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Optional C11 Proof Compiler host for `prove_hypothesis` (default-OFF behind `KOVO_PROVE_HYPOTHESIS_V1`). */ readonly proveHypothesis?: ProveHypothesisHost | null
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
      const executedScript = withReproducerPrimitives(trimmedScript, { vulnClass: args.vulnClass ?? null }) // purpose-less ctx.canary.mint defaults per vulnClass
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
          capabilityVault: custody.vault, ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}), // script tenancy mints must reach the adjudicator's ledger
          ...(compositeOpts ? { compositeVerifyOptions: compositeOpts } : {}),
        })
        const comp = proof.compositeReceipt?.verification.confirmed === true ? proof.compositeReceipt : null
        const single = proof.receipt?.verification.confirmed === true ? proof.receipt : null
        let confirmed = Boolean(proof.verdict.confirmed && (comp || single))
        let rawReason = comp?.verification.reason ?? single?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason ?? 'kernel rejected script'
        let adjudicatedReceiptRow: ReplayProofReceiptRow | undefined
        if (proof.hostTranscript) bindHostMintsFromSignedTranscript(deps.hostMintLedger, proof.hostTranscript, run.id, grant.personas ?? new Map())
        // One authoritative seam: claim-less (plain 5-primitive) transcripts and single-boundary composite
        // `edge_binding` rejections are judged by the HostTranscriptAdjudicator over the HMAC-signed host transcript.
        const adj = confirmed ? null : adjudicateScriptProofTranscript({
          proof, runId: run.id, personas: grant.personas ?? new Map(),
          ...(args.vulnClass ? { vulnClassHint: args.vulnClass } : {}),
          ...(deps.hostMintLedger ? { hostMintLedger: deps.hostMintLedger } : {}),
          ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
          credentialProvenance: deps.credentialProvenance ?? null, kisSink: liveKisSink(host.storage, run.id),
        })
        if (adj) rawReason = adj.reason
        if (adj?.confirmed && adj.receiptRow) { confirmed = true; adjudicatedReceiptRow = adj.receiptRow }
        if (!confirmed) {
          rejectedScriptDigests.add(scriptLoopKey)
          const codes = adj ? scriptAdjudicationRejectCodes(adj) : classifyV9VerifyRejection({ gap: 'v9_kernel_rejected', kernelReason: proof.verdict.reason, kernelRejectedBy: proof.verdict.rejectedBy })
          return reject(null, rawReason, codes, extractRedactedScriptDiagnostics(proof, secrets), undefined, adj)
        }
        const reason = redact(rawReason, secrets).slice(0, 240)
        const persisted = await persistConfirmedScriptProofFinding({
          host, run, assignment, proof, script: executedScript, veto: { seam: deps.confirmVeto, oracleId: adj?.oracleId ?? null, hostMintLedger: deps.hostMintLedger },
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

  // One authoritative persistence seam for host-adjudicated `verify_claim` / `run_experiment` verdicts (enum-only event detail).
  const settleAdjudication = async (tool: 'verify_claim' | 'run_experiment', out: TranscriptAdjudicationOutcome, hostSteps: readonly ReplayTranscriptExchange[], vulnClassHint?: string, recorded?: readonly RecordedRequestExchange[]): Promise<HostAdjudicatedToolOutcome> => {
    const reason = redact(out.reason, secrets).slice(0, 240), confirmed = out.confirmed && out.receiptRow !== undefined
    const base: HostAdjudicatedToolOutcome = { confirmed: false, reason, oracleId: out.oracleId, adjudicatorPath: out.adjudicatorPath, vulnClass: out.vulnClass, rejectedBy: confirmed ? null : (out.rejectedBy ?? 'host_transcript_adjudicator'), missingFact: confirmed ? null : out.missingFact, ...(!confirmed && out.recoveryHint ? { recoveryHint: out.recoveryHint } : {}), exchangeIds: [...out.exchangeIds], ...(out.replayVerifiedCount !== undefined ? { replayVerifiedCount: out.replayVerifiedCount } : {}) }
    const cited = hostSteps.filter(st => out.exchangeIds.includes(st.exchangeId)) // receipt-cited exchanges only (never earlier replay passes)
    const persisted = confirmed ? await persistConfirmedScriptProofFinding({ host, run, assignment, script: null, veto: { seam: deps.confirmVeto, oracleId: out.oracleId, recorded, personas: grant.personas, hostMintLedger: deps.hostMintLedger }, hostSteps: cited.length > 0 ? cited : hostSteps.slice(-8), adjudicatedReceiptRow: out.receiptRow!, reason, approvedOrigins, secrets, ...(vulnClassHint ? { vulnClassHint } : {}) }) : null
    if (persisted) metrics.confirmedPersisted += 1
    try { host.storage.event(run.id, `v9.option7.${tool}`, `${tool} ${persisted ? 'confirmed' : 'rejected'} (${out.oracleId})`, { assignmentId: assignment.id, confirmed: Boolean(persisted), oracleId: out.oracleId, adjudicatorPath: out.adjudicatorPath, ...(persisted ? { findingId: persisted.findingId } : { rejectedBy: base.rejectedBy, missingFacts: base.missingFact ? [base.missingFact] : [] }) }) } catch { /* ignore if closed */ }
    return persisted ? { ...base, confirmed: Boolean(out.confirmed && persisted), findingId: persisted.findingId, origin: persisted.origin, method: persisted.method, path: persisted.path, vulnClass: persisted.vulnClass } : base
  }
  const { runExperiment, adjudicateLiveClaim } = buildLiveExperimentRunner(deps)
  const adjudicateClaim = async (claim: V11OracleClaim, recorded: readonly RecordedRequestExchange[], vulnClassHint?: string): Promise<HostAdjudicatedToolOutcome> => { const { out, hostSteps, recorded: all } = await adjudicateLiveClaim(claim, recorded, vulnClassHint); return settleAdjudication('verify_claim', out, hostSteps, vulnClassHint, all) }

  return {
    codeGraph: createCodeGraphToolSession({ repoRoot: deps.repoRoot ?? null }), ...(deps.proveHypothesis ? { proveHypothesis: deps.proveHypothesis } : {}),
    getVerifyScriptBudget: getScriptBudget,
    submitVerifyScript: Object.assign(submitVerifyScript, { adjudicateClaim }),
    async runExperimentPlan({ canary: rawCanary, ...plan }) {
      const canary = rawCanary ?? plan.flowCanary, mint = canary ? deps.hostMintLedger?.find(m => m.canary === canary) : undefined
      if (canary && (!mint || mint.mintedInExchangeId)) { // the experiment adjudicates its OWN fresh transcript: its victim_setup arm must be the canary's first (binding) use
        return { confirmed: false, reason: mint ? 'canary_already_bound: canary was already written by an earlier exchange' : 'canary_unknown: canary was not minted by the host this run', oracleId: plan.bugClass, adjudicatorPath: 'none', vulnClass: plan.vulnClassHint ?? plan.bugClass, rejectedBy: 'host_preflight', missingFact: 'victim_anchor', recoveryHint: 'Next step: mint a FRESH canary with mint_canary({"purpose":"victim_seed","principalId":"<victim>"}) and write it in this experiment\'s victim_setup arm (never reuse a canary another request already carried).', exchangeIds: [] }
      }
      const steps: ReplayTranscriptExchange[] = [], recorded: RecordedRequestExchange[] = [], out = await runExperiment(plan, steps, recorded)
      bindHostMintsFromRecordedExchanges(deps.hostMintLedger, recorded, grant.personas ?? new Map()); return settleAdjudication('run_experiment', out, steps, plan.vulnClassHint, recorded) // bind AFTER every clean replay pass (each re-seeds a fresh fact log)
    },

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
