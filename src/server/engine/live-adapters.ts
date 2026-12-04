/**
 * V9-B2 Live Host Adapters — connects the Option 7 v9 engine to Kovo's real production services:
 * `providerPool` (LLM fallback ladder + prompt_cache_key + spend/budget/timeout caps),
 * `RequestBroker` (scoped HTTP egress + live persona credential injection, zero raw `fetch()`),
 * white-box mounted repo resolution + sandboxed `repo_bash` (`repo-bash.ts`),
 * real confirmation-kernel verification (`compileTraceToKovoVerifyScript` + `runAgentScriptProof`),
 * and native `Store` persistence + terminal run closure.
 */
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { Finding, HttpMethod } from '../../domain.ts'
import { preserveAnonSentinelOnProbeSteps } from '../../replay-spec.ts'
import type { PersonaAuthManager, PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas, type ResolvedPersona } from '../boundary/custody/vault.ts'
import { BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest, type BrokerWebsocketRequest, type BrokerWebsocketResult, type Grant, type RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import { evaluateRequestBudget, unwrapOrThrow } from '../core/fx/index.ts'
import { liveRunScope } from '../run-disposers.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../persona-privilege.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { resolveAppAsset } from '../runtime/app-paths.ts'
import { resolveProfilePoolForRole, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { VerifyScriptRequest, VerifyScriptResult, WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { ReplayProofReceiptRow } from '../storage/schema.ts'
import type { AgentScriptProofRecord, Assignment, Run, Store } from '../store.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { agentProofAttribution, serializeCompositeProofReceiptRow } from '../verify/inline/exec-verify.ts'
import { collectDataAccessObligations, type GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import { extractPolicyModel, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { buildHostRolePremisesFromPolicy, buildMinimalTenancyReplaySpec, mintTenancyCanaryIntoLedger, registerBaselineIdsFromExchange, seedHostMintLedgerFromGrant, selectSecondaryTenancyOracle, type HostCanaryMintRecord, type IntraTenantRolePremise, type LiveTenancyOracleId, type VerifyChainOracleHints, type VerifyChainPreflightRejectEvent, type VerifyChainPreflightSink } from '../verify/inline/live-tenancy-verifier.ts'
import { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { adjudicateTranscript, adjudicateTranscriptWithChoreography, bugClassFromVulnClassHint } from '../verify/adjudicator/transcript-adjudicator.ts'
import { createLiveChoreographySeam, type LiveChoreographySeam } from '../verify/inline/verify-auto-choreograph.ts'
import { adjudicateScriptProofTranscript, scriptAdjudicationRejectCodes } from '../verify/adjudicator/script-proof-adjudication.ts'
import { persistMatrixTenancyFinding, type MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import { loadRuntimeServerActionsFromStorage } from './probing-helpers.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../verify/rpc/verify-rpc.ts'
import { allowedPersonasForV9Verify, buildCompositeVerifyOptionsFromGrant, extractTargetTenantFromExchange, isCrossTenantOwnerAuthzClass, resolvePersonaCrossTenant, runAgentScriptProof } from '../verify/script/agent-script-proof.ts'
import { runCandidateLocally } from '../verify/script/verify-runner.ts'
import type { SecurityInvariant } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { buildV9LiveRepoBashAndBrowserSeam, resolveV9RepoDir } from './repo-bash.ts'
import { serializeVerifierByOrigin } from './verify-origin-queue.ts'
import { hostOwnerSetupExchangeIds, isNamedPersona, isVictimSetupDraft, ownerSetupVulnClass, scopeV9ScriptPersonas, scopeV9TraceInputs, v9PersonaAdmitsOrigin, v9PersonaOriginScopesFromGrant, type V9PersonaOriginScopes } from './verify-persona-scope.ts'
import { HostTimeoutBreaker, sendThroughHostBreaker, type HostTimeoutBreakerOptions } from './host-timeout-breaker.ts'
import { assertV9BrokerAdmissible, buildV9Grant, createV9CoverageLedger, createV9RoundTracker, markV9InvestigationPhase, persistV9ThreatModel, recordV9OriginCoverage,
  seedV9BreakerFromPriorQuarantine, settleV9SeededSteps, v9EdgeProtectedOrigins, v9PersonaOriginScope, v9Wave2RoundOf, type V9CoverageLedger, type V9CoverageRecorder, type V9PriorQuarantine, } from './live-seam-helpers.ts'
import { resolveMatrixSweepActors } from './matrix-sweep-confirm.ts'
import { harvestSeedRedirectIds } from './matrix-sweep-protocol-slots.ts'
import { armOnlyPrincipalIdsOf } from './prompt-views.ts'
import { createV9TurnDriver, type V9TurnTimeoutOverrides } from './live-turn-driver.ts'
import { createV9LiveOracleHandlers } from './oracle-tool-handlers.ts'
import { liveKisSink } from './live-confirm-veto.ts'
import { createLiveProveHypothesisHost } from './option7-prove-hypothesis.ts'
import { resolveSpecialistModelPool } from './specialist-auditors.ts'
import { captureV9ExchangeCustody, createV9CorroboratedVerifier, type HostExchangeCustodyMeta } from './corroborated-verify.ts'
import { brokerExchangeRowInput, composeKernelFindingNarrative, kernelFindingVulnClass, kernelReceiptShape, linkReceiptExchangeIds, replayTranscriptExchangesOf, type ReplayTranscriptExchange } from './finding-narrative.ts'
import { decodeRecordedResponseJson, stripNamedSecrets } from './corroborated-verify-helpers.ts'
import { attachRawCapture } from './option7-coordinator.ts'
import { isGenuineMultiHopDraft, withRecordedTranscriptAdjudication } from './option7-tools.ts'
import { buildDerivedCryptoVerifyScript, hasDuplicateJsonKey, matchHostExchangeIds } from './option7-helpers.ts'
import { hydratePersonaLedgerFromStorage, PersonaObjectLedger } from './persona-object-ledger.ts'
import { adoptV9RunWorldState, releaseV9RunWorldState } from './run-world-state.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import { classifyV9VerifyRejection, type V9VerifyGap } from './verify-reject-telemetry.ts'
import type { ArmScopedPrincipalPolicy, EngineHttpRequest, EngineHttpResponse, NonProbeArm, Option7FactRecord, Option7HttpTransport,
  Option7RaceTransport, Option7RunResult, Option7TurnDriver, Option7Verifier, RawResponseCapture } from './option7-coordinator.ts'
import type { GridPersonaPrincipal, GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { V9Option7ExecutionSeam } from './index.ts'
import { attempt, degradeTo, reportDegradedStages } from '../core/result/stage-result.ts'

export { resolveV9RepoDir }
export { buildV9Grant, V9_STATE_CHANGE_DENIAL_CODE, type V9CoverageEntry, type V9CoverageRecorder, type V9PriorQuarantine } from './live-seam-helpers.ts'

export type V9TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

export interface V9LiveMetrics {
  probesSent: number; costUsd: number; tokens: number
  confirmedPersisted: number; startedAt: number; terminationReason: V9TerminationReason
}

export interface V9LiveSeamHost {
  readonly storage: Store; readonly broker: RequestBroker; readonly personaAuth: PersonaAuthManager; readonly canaryBroker: CanaryBroker
  readonly backend?: WorkerBackend; readonly maxDurationMs: number; readonly profiles: readonly ResolvedModelProfile[]; readonly signal: AbortSignal
  readonly permitted: (run: Run, origin: string) => boolean; readonly turnTimeouts?: V9TurnTimeoutOverrides; readonly recordCoverage?: V9CoverageRecorder
  readonly hostTimeouts?: HostTimeoutBreakerOptions; readonly claimLiveAssignment?: (assignment: Assignment) => (() => void) | null
  readonly priorQuarantine?: (run: Run) => readonly V9PriorQuarantine[]; readonly browserDiscovery?: boolean
}

const VALID_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READ_ONLY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const PERSONA_OWNED_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie'])
const STRIPPED_STATE_HDRS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'connection'])
const STRUCTURED_LEAF_RE = /[\d_\-.@:/]/, UPPER_RE = /[A-Z]/, LOWER_RE = /[a-z]/
const ENTITY_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z]{2,12}[_-][A-Za-z0-9_-]{2,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)$/i
const VERSION_SEG_RE = /^v\d+$/i, PRUNED_EX_RE = /pruned\s+[^\n"]*\bexchange\s+"([^"]+)"/
const CACHE_ST_EDGE_RE = /ch\.stateTransition\(\{\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",\s*entityId:\s*"cache:/g
const ST_EDGE_TO_RE = /ch\.stateTransition\(\{\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",[^}]*ablationExchange:\s*ctrl\s*\}\)/g
const DIGEST_EDGE_RE = /ch\.edge\(\{\s*kind:\s*"value_binding",\s*fromHopId:\s*"step_(\d+)",\s*toHopId:\s*"step_(\d+)",\s*valueDigest:\s*await _sha256\(v_\d+\)\s*\}\)/g
const STEP_LINE_RE = /step_(\d+)\s*=\s*await\s+(?:ch\.step|ctx\.http_send)\([^\n]+/g
const CTRL_LINE_RE = /ctrl\s*=\s*await\s+ch\.control\([^\n]+/
const AS_FIELD_RE = /\bas:\s*"([^"]+)"/
const SDK_DIR = resolveAppAsset('worker/kovo_verify', import.meta.url)

const isKernelBindingLeaf = (raw: string): boolean => { const t = raw.trim(); return t.length >= 16 || STRUCTURED_LEAF_RE.test(t) || (UPPER_RE.test(t) && LOWER_RE.test(t)) }
function readJsonDotPath(root: unknown, dotPath: string): unknown {
  let cur: unknown = root
  for (const part of dotPath.replace(/^\$\.?/, '').split('.')) {
    if (!part || !cur || typeof cur !== 'object') return undefined
    const b = part.indexOf('[')
    if (b >= 0) { const k = part.slice(0, b), idx = Number(part.slice(b + 1, part.indexOf(']'))), arr = k ? (cur as Record<string, unknown>)[k] : cur; cur = Array.isArray(arr) && Number.isInteger(idx) ? arr[idx] : undefined } else cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}
const extractPathLiteralEntity = (pathAndQuery: string): string | undefined => (pathAndQuery.split('?')[0] ?? '/').split('/').filter(Boolean).find(seg => seg.length >= 3 && !VERSION_SEG_RE.test(seg) && ENTITY_ID_SEG_RE.test(seg))

function buildSameActorStateTransitionScript(params: { mutEx: RecordedRequestExchange; termEx: RecordedRequestExchange; ctrlEx?: RecordedRequestExchange; vulnClass: string; persona: string; runOrigin: string; title: string }): string {
  const { mutEx, termEx, ctrlEx, vulnClass, persona, runOrigin, title } = params
  const cleanHdrs = (h?: Readonly<Record<string, string>>): Record<string, string> => Object.fromEntries(Object.entries(h ?? {}).filter(([k]) => !STRIPPED_STATE_HDRS.has(k.toLowerCase())))
  const tgt = (ex: RecordedRequestExchange): string => { const pq = ex.pathAndQuery?.startsWith('/') ? ex.pathAndQuery : `/${ex.pathAndQuery ?? ''}`; return ex.origin.toLowerCase() === runOrigin.toLowerCase() ? JSON.stringify(pq) : `{ origin: ${JSON.stringify(ex.origin)}, path: ${JSON.stringify(pq)} }` }
  const optsOf = (ex: RecordedRequestExchange, extra: string[]): string => { const hdrs = cleanHdrs(ex.requestHeaders), body = ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : undefined); return `{ ${[`method: ${JSON.stringify(ex.method.toUpperCase())}`, `as: ${JSON.stringify(persona)}`, ...(Object.keys(hdrs).length ? [`headers: ${JSON.stringify(hdrs)}`] : []), ...(body !== undefined ? [`body: ${JSON.stringify(body)}`] : []), ...extra].join(', ')} }` }
  const ctrlSrc = ctrlEx ?? termEx, entityId = extractPathLiteralEntity(mutEx.pathAndQuery) ?? extractPathLiteralEntity(termEx.pathAndQuery) ?? persona
  const impact = `Verified ${vulnClass} state transition (${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]} -> ${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}).`
  return ['export default async function (ctx) {', `  const ch = ctx.chain(${JSON.stringify(`v9-st-${vulnClass}`)}, ${JSON.stringify(vulnClass)})`, `  const ctrl = await ch.control(${tgt(ctrlSrc)}, ${optsOf(ctrlSrc, ['session: "ctrl_clean"'])})`, `  const step_1 = await ch.step(${tgt(mutEx)}, ${optsOf(mutEx, ['hopId: "step_1"', `entityId: ${JSON.stringify(entityId)}`, `claimedDelta: ${JSON.stringify(`${mutEx.method.toUpperCase()} ${mutEx.pathAndQuery.split('?')[0]}`)}`])})`, `  const step_2 = await ch.step(${tgt(termEx)}, ${optsOf(termEx, ['hopId: "step_2"', `claimedDelta: ${JSON.stringify(`${termEx.method.toUpperCase()} ${termEx.pathAndQuery.split('?')[0]}`)}`])})`, `  ch.stateTransition({ fromHopId: "step_1", toHopId: "step_2", entityId: ${JSON.stringify(entityId)}, ablationExchange: ctrl })`, `  const proof = await ch.prove({ terminalHopId: "step_2", terminalExchange: step_2, control: ctrl, claimedImpact: ${JSON.stringify(impact)} })`, `  return ctx.result({ title: ${JSON.stringify(title.slice(0, 300))}, severity: "high", description: proof.reason || ${JSON.stringify(impact)} })`, '}'].join('\n')
}

export function compileV9TraceScript(params: {
  draft: CompiledReplayDraft; matched: { exchangeIds: string[]; terminalExchangeId?: string; controlExchangeId?: string; readbackExchangeId?: string }
  vulnClass: string; compileExchanges: RecordedRequestExchange[]; readbackExchangeId?: string; allowedPersonas: string[]
  personaMetadata: readonly PersonaMetadataInput[]; personaOriginScopes?: V9PersonaOriginScopes
}): { script?: string; reason?: string; warnings?: string[] } {
  const { draft, matched, vulnClass, readbackExchangeId, personaMetadata, personaOriginScopes: scopes } = params
  const termOrigin = draft.terminal.origin, admitsTerm = (p?: string): p is string => isNamedPersona(p) && v9PersonaAdmitsOrigin(scopes, p, termOrigin)
  const ownerSetupIds = hostOwnerSetupExchangeIds(draft, matched.exchangeIds, params.compileExchanges), scoped = scopeV9TraceInputs({ draft, matched, compileExchanges: params.compileExchanges, allowedPersonas: params.allowedPersonas, scopes, ownerSetupExchangeIds: ownerSetupIds })
  if ('reason' in scoped) return { reason: scoped.reason }
  const { compileExchanges, allowedPersonas } = scoped, scopeWarnings = scoped.warnings.length ? { warnings: scoped.warnings } : {}
  const guard = (raw: string): string => scopeV9ScriptPersonas(raw, termOrigin, scopes).script, byId = new Map(compileExchanges.map(ex => [ex.exchangeId, ex] as const))
  const termHop = draft.hops[draft.hops.length - 1], termUsesCap = (termHop?.consumedCapabilities.length ?? 0) > 0
  let effAttacker = (!termUsesCap && admitsTerm(termHop?.personaId)) ? termHop.personaId : ([...draft.hops].reverse().find(h => admitsTerm(h.personaId))?.personaId ?? (admitsTerm(draft.control.request.personaId) ? draft.control.request.personaId : undefined))
  let curIds = [...matched.exchangeIds], ctrlExId = matched.controlExchangeId, resetCtrl = false
  const terminalId = matched.terminalExchangeId ?? curIds[curIds.length - 1], title = `v9 ${vulnClass} on ${draft.terminal.method} ${draft.terminal.path}`
  const reproNotes = `Verified ${vulnClass} differential boundary on ${draft.terminal.origin} ${draft.terminal.method} ${draft.terminal.path} across ${draft.hops.length} causal hop(s).`
  for (let iter = 0; iter < Math.min(8, matched.exchangeIds.length + 2); iter += 1) {
    const compiled = compileTraceToKovoVerifyScript({
      submission: { title, reproNotes, vulnClass, ...(vulnClass === 'economic_conservation' ? { oracleFamily: 'economic_conservation' } : vulnClass === 'temporal_revocation' ? { oracleFamily: 'temporal_revocation' } : {}), exchangeIds: curIds, ...(effAttacker ? { attackerPersona: effAttacker } : {}), ...(ownerSetupIds.length ? { ownerSetupExchangeIds: ownerSetupIds.filter(id => curIds.includes(id)) } : {}), ...(terminalId ? { terminalExchangeId: terminalId } : {}), ...(ctrlExId ? { controlExchangeId: ctrlExId } : {}), ...(readbackExchangeId ? { readbackExchangeId } : {}) },
      exchanges: compileExchanges, allowedPersonas, personaMetadata, runOrigin: draft.terminal.origin,
    })
    if (!compiled.ok || !compiled.script) return { reason: `compile: ${compiled.uncompilableReasons.join('; ') || 'failed'}` }
    const script = guard(compiled.script), prunedIds = new Set<string>()
    for (const w of compiled.warnings) { const m = PRUNED_EX_RE.exec(w); if (m?.[1]) prunedIds.add(m[1]) }
    const surviving = curIds.filter(id => !prunedIds.has(id) && id !== ctrlExId && id !== readbackExchangeId).map(id => byId.get(id)).filter((e): e is RecordedRequestExchange => Boolean(e))
    const stepMeta = new Map<number, { persona?: string; hasCap: boolean }>()
    for (const m of script.matchAll(STEP_LINE_RE)) stepMeta.set(Number(m[1]), { persona: AS_FIELD_RE.exec(m[0])?.[1], hasCap: m[0].includes('capability:') })
    // 1) Reject unverifiable synthetic `cache:*` state transitions (actor discontinuity or read-only GET -> GET).
    let dropId: string | undefined
    for (const m of script.matchAll(CACHE_ST_EDGE_RE)) {
      const a = Number(m[1]), b = Number(m[2]), exA = surviving[a - 1], exB = surviving[b - 1]
      if (!exA || !exB || exA.exchangeId === terminalId) continue
      const pA = (stepMeta.get(a)?.persona ?? exA.persona ?? '').trim().toLowerCase(), pB = (stepMeta.get(b)?.persona ?? exB.persona ?? '').trim().toLowerCase()
      if (pA !== pB || (READ_ONLY_METHODS.has(exA.method.toUpperCase()) && READ_ONLY_METHODS.has(exB.method.toUpperCase()))) { dropId = exA.exchangeId; break }
    }
    // 2) Reject non-binding-leaf plain-slug `valueDigest: await _sha256(v_N)` edges (fails kernel isBindingLeafToken).
    if (!dropId) {
      for (const m of script.matchAll(DIGEST_EDGE_RE)) {
        const a = Number(m[1]), b = Number(m[2]), exA = surviving[a - 1], binding = exA && exA.exchangeId !== terminalId ? compiled.inferredBindings.find(ib => ib.fromStep === a && ib.toStep === b && ib.kind === 'var') : undefined
        const val = binding && exA ? readJsonDotPath(exA.responseJson ?? tryJson(exA.responseBody), binding.selector) : undefined
        if (typeof val === 'string' && !isKernelBindingLeaf(val)) { dropId = exA!.exchangeId; break }
      }
    }
    if (dropId && curIds.length > 1) { curIds = curIds.filter(id => id !== dropId); continue }
    // 3) Enforce same-actor ablation control parity on state_transition_binding edges.
    if (!resetCtrl && script.includes('ch.stateTransition(')) {
      const ctrlPersona = (AS_FIELD_RE.exec(CTRL_LINE_RE.exec(script)?.[0] ?? '')?.[1] ?? '').trim().toLowerCase()
      let targetPersona: string | undefined
      for (const m of script.matchAll(ST_EDGE_TO_RE)) {
        const metaB = stepMeta.get(Number(m[2])), pB = metaB?.persona?.trim()
        if (pB && !metaB?.hasCap && isNamedPersona(pB) && pB.toLowerCase() !== ctrlPersona) { targetPersona = pB; break }
      }
      if (targetPersona) { resetCtrl = true; ctrlExId = undefined; effAttacker = targetPersona; continue }
    }
    // 4) Preserve same-actor mutating prerequisite pruned when no shared path ID exists (e.g. role PATCH -> protected GET).
    if (!script.includes('ch.stateTransition(') && prunedIds.size > 0 && terminalId) {
      const termEx = byId.get(terminalId), termP = termEx?.persona?.trim()
      if (termEx && isNamedPersona(termP) && !termUsesCap) {
        const mutEx = curIds.filter(id => prunedIds.has(id) && id !== terminalId).map(id => byId.get(id)).find((ex): ex is RecordedRequestExchange => Boolean(ex && MUTATION_METHODS.has(ex.method.toUpperCase()) && ex.status >= 200 && ex.status < 300 && ex.persona?.trim().toLowerCase() === termP.toLowerCase() && ex.timestampMs <= termEx.timestampMs))
        if (mutEx) {
          const ctrlEx = ctrlExId ? byId.get(ctrlExId) : undefined, safeCtrl = ctrlEx && ctrlEx.persona?.trim().toLowerCase() === termP.toLowerCase() ? ctrlEx : undefined
          return { script: guard(buildSameActorStateTransitionScript({ mutEx, termEx, ...(safeCtrl ? { ctrlEx: safeCtrl } : {}), vulnClass, persona: termP, runOrigin: draft.terminal.origin, title })), ...scopeWarnings }
        }
      }
    }
    return { script, ...scopeWarnings }
  }
  return { reason: 'compile: exceeded sanitization iterations', ...scopeWarnings }
}

const normalizeMethod = (raw?: string): HttpMethod => { const u = (raw ?? 'GET').trim().toUpperCase(); return (VALID_METHODS.has(u) ? u : 'GET') as HttpMethod }

function tryJson(raw?: string): unknown { const t = raw?.trim(); if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined; try { return JSON.parse(t) } catch { return undefined } }
function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const raw = typeof path === 'string' ? path.trim() : '', base = raw.length === 0 ? '/' : (raw.startsWith('/') ? raw : `/${raw}`)
  if (base.startsWith('//')) throw new TypeError(`Invalid protocol-relative path: ${base.slice(0, 80)}`)
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local'); for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v)); return `${u.pathname}${u.search}`
}
const effectiveDurationMs = (run: Run, fallbackMaxMs: number): number => { const cap = Number((run as { maxDurationMs?: number }).maxDurationMs); return Number.isFinite(cap) && cap > 0 ? cap : (Number.isFinite(fallbackMaxMs) && fallbackMaxMs > 0 ? fallbackMaxMs : 30 * 60_000) }
/** Operator per-branch turn budget (`workerMaxTurns`) passed through UNCLAMPED; absent/invalid -> `undefined` so `Option7Engine.maxTurns()` (run budgets + stall guard) governs. */
export const computeV9MaxTurnsPerBranch = (run: Pick<Run, 'workerMaxTurns'>): number | undefined => { const raw = Number((run as { config?: { workerMaxTurns?: number } }).config?.workerMaxTurns ?? run.workerMaxTurns); return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : undefined }
/** Reserve a 15s graceful shutdown margin when run duration >= 30s so Option 7 completes before external stop timers fire. */
export const computeV9DeadlineMs = (startedAt: number, maxDurationMs: number): number => { const effective = Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : 30 * 60_000; return startedAt + (effective >= 30_000 ? Math.max(10_000, effective - 15_000) : effective) }
const CANONICAL_ROLES: readonly string[] = ['superadmin', 'owner', 'admin', 'billing', 'manager', 'editor', 'member', 'user', 'viewer', 'readonly', 'guest']
const parseCanonicalRole = (raw?: string): string | undefined => { const toks = (raw ?? '').trim().toLowerCase().split(/[^a-z0-9]+/); return CANONICAL_ROLES.find(r => toks.includes(r)) }
function checkRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): V9TerminationReason | null {
  if (metrics.terminationReason !== 'completed') return metrics.terminationReason
  if (host.signal.aborted) return (metrics.terminationReason = 'aborted')
  if (Date.now() >= deadlineMs) return (metrics.terminationReason = 'timed_out')
  return host.storage.checkBudgetExceeded(runId) ? (metrics.terminationReason = 'budget_exhausted') : null
}
function assertRunLimit(host: V9LiveSeamHost, runId: string, metrics: V9LiveMetrics, deadlineMs: number): void {
  const reason = checkRunLimit(host, runId, metrics, deadlineMs)
  if (reason === 'budget_exhausted') throw new BudgetExceededError('Run spend or request budget exceeded.')
  if (reason === 'timed_out') throw new Error('Run duration limit reached.')
  if (reason === 'aborted') throw new Error('Run aborted.')
}
/** Resolve the mounted white-box repository directory for a project, if present. */
function extractOpenApiSpecRoutes(storage: Store, run: Run, approvedOrigins: readonly string[]): GridRoute[] {
  const out: GridRoute[] = []; let specs: ReturnType<Store['listProjectSpecsFull']> = []
  try { specs = storage.listProjectSpecsFull(run.projectId) } catch { return out }
  for (const spec of specs) {
    const parsed = tryJson(spec.content), paths = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as { paths?: unknown }).paths : null
    const origin = (spec.origin && approvedOrigins.includes(spec.origin) ? spec.origin : approvedOrigins[0])?.toLowerCase()
    if (!origin || !paths || typeof paths !== 'object' || Array.isArray(paths)) continue
    for (const [pathTemplate, ops] of Object.entries(paths as Record<string, unknown>)) {
      if (!pathTemplate.startsWith('/') || !ops || typeof ops !== 'object' || Array.isArray(ops)) continue
      for (const verb of Object.keys(ops as Record<string, unknown>)) { const method = verb.toUpperCase(); if (VALID_METHODS.has(method)) out.push({ routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true }) }
    }
  }
  return out
}

export interface Phase0RuntimeOpenApiOp { readonly method: string; readonly path: string; readonly serviceOrigin?: string; readonly operationId?: string }
export interface Phase0RuntimeApiDep { readonly producer: string; readonly consumer: string; readonly resourceKey: string; readonly producerOrigin?: string; readonly consumerOrigin?: string }
export interface Phase0RuntimeCatalogs { readonly sdlOperations: readonly GraphqlSdlOperation[]; readonly openApiOperations: readonly Phase0RuntimeOpenApiOp[]; readonly apiDependencies: readonly Phase0RuntimeApiDep[]; readonly graphqlEndpoints: ReadonlyArray<{ readonly origin: string; readonly endpoint: string }> }
const GQL_KIND_TO_SDL_TYPE: Readonly<Record<string, GraphqlSdlOperation['type']>> = { query: 'Query', mutation: 'Mutation', subscription: 'Subscription' }
const strTrim = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Merge primary (on-disk SDL) and secondary (Phase-0 runtime catalog) GraphQL operations, deduped by `type:field`. */
export function mergeGraphqlSdlOperations(primary: readonly GraphqlSdlOperation[], secondary: readonly GraphqlSdlOperation[]): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [], seen = new Set<string>()
  for (const op of [...primary, ...secondary]) {
    const field = op.field.trim(), key = `${op.type}:${field}`
    if (!field || seen.has(key)) continue
    seen.add(key); out.push(field === op.field ? op : { ...op, field })
  }
  return out
}

/** Read Phase-0 `runtime_graphql_catalog`, `runtime_openapi_catalog`, and `runtime_api_dependencies` note facts from storage. */
export function loadPhase0RuntimeCatalogsFromStorage(storage: { listFacts?: (runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }) => ReadonlyArray<{ id: string; kind: string; origin?: string | null; data?: Record<string, unknown> | null; tainted?: boolean }> }, runId: string): Phase0RuntimeCatalogs {
  const sdlOperations: GraphqlSdlOperation[] = [], openApiOperations: Phase0RuntimeOpenApiOp[] = [], apiDependencies: Phase0RuntimeApiDep[] = [], graphqlEndpoints: Array<{ readonly origin: string; readonly endpoint: string }> = []
  const seenSdl = new Set<string>(), seenEp = new Set<string>(), seenOa = new Set<string>(), seenDep = new Set<string>()
  try {
    for (const fact of storage.listFacts?.(runId, { includeTainted: false, kind: 'note', limit: 500 }) ?? []) {
      const data = !fact.tainted && fact.data && typeof fact.data === 'object' ? fact.data : null
      if (!data || typeof data.subkind !== 'string') continue
      const fbOrigin = (strTrim(data.origin) || strTrim(fact.origin)).toLowerCase()
      if (data.subkind === 'runtime_graphql_catalog' && data.graphqlCatalog && typeof data.graphqlCatalog === 'object') {
        const cat = data.graphqlCatalog as Record<string, unknown>, ep = strTrim(cat.endpoint).startsWith('/') ? strTrim(cat.endpoint) : '/graphql', origin = (strTrim(cat.serviceOrigin) || fbOrigin).toLowerCase()
        if (origin && !seenEp.has(`${origin}|${ep}`)) { seenEp.add(`${origin}|${ep}`); graphqlEndpoints.push({ origin, endpoint: ep }) }
        for (const raw of Array.isArray(cat.fields) ? cat.fields : []) {
          if (!raw || typeof raw !== 'object') continue
          const f = raw as Record<string, unknown>, field = strTrim(f.name), type = GQL_KIND_TO_SDL_TYPE[strTrim(f.kind).toLowerCase()]
          if (field && type && !seenSdl.has(`${type}:${field}`)) { seenSdl.add(`${type}:${field}`); sdlOperations.push({ type, field, file: `runtime:${ep}`, line: 0 }) }
        }
      } else if (data.subkind === 'runtime_openapi_catalog' && Array.isArray(data.openApiOperations)) {
        for (const raw of data.openApiOperations) {
          if (!raw || typeof raw !== 'object') continue
          const op = raw as Record<string, unknown>, method = strTrim(op.method).toUpperCase(), path = strTrim(op.path), serviceOrigin = (strTrim(op.serviceOrigin) || fbOrigin).toLowerCase(), operationId = strTrim(op.operationId) || undefined
          if (VALID_METHODS.has(method) && path.startsWith('/') && !seenOa.has(`${serviceOrigin}|${method}|${path}`)) { seenOa.add(`${serviceOrigin}|${method}|${path}`); openApiOperations.push({ method, path, ...(serviceOrigin ? { serviceOrigin } : {}), ...(operationId ? { operationId } : {}) }) }
        }
      } else if (data.subkind === 'runtime_api_dependencies' && Array.isArray(data.apiDependencies)) {
        for (const raw of data.apiDependencies) {
          if (!raw || typeof raw !== 'object') continue
          const d = raw as Record<string, unknown>, producer = strTrim(d.producer), consumer = strTrim(d.consumer), resourceKey = strTrim(d.resourceKey)
          const producerOrigin = (strTrim(d.producerOrigin) || fbOrigin).toLowerCase(), consumerOrigin = (strTrim(d.consumerOrigin) || fbOrigin).toLowerCase(), k = `${producerOrigin}|${producer}|${consumerOrigin}|${consumer}|${resourceKey}`
          if (producer && consumer && resourceKey && !seenDep.has(k)) { seenDep.add(k); apiDependencies.push({ producer, consumer, resourceKey, ...(producerOrigin ? { producerOrigin } : {}), ...(consumerOrigin ? { consumerOrigin } : {}) }) }
        }
      }
    }
  } catch { /* Phase-0 runtime catalogs are additive */ }
  return { sdlOperations, openApiOperations, apiDependencies, graphqlEndpoints }
}

/** Merge in-scope Phase-0 runtime catalog endpoints (GraphQL, OpenAPI, API dependencies) into `routes` (deduped). */
export function mergePhase0CatalogRoutes(baseRoutes: readonly GridRoute[], catalogs: Phase0RuntimeCatalogs, approvedOrigins: readonly string[]): GridRoute[] {
  const approvedSet = new Set(approvedOrigins.map(o => o.trim().toLowerCase()).filter(Boolean)), seen = new Set(baseRoutes.map(r => r.routeKey)), out: GridRoute[] = [...baseRoutes]
  const addOp = (originRaw: string | undefined, methodRaw: string, pathRaw: string): void => {
    const origin = originRaw?.trim().toLowerCase() ?? '', method = methodRaw.trim().toUpperCase(), pathTemplate = pathRaw.trim(), routeKey = `${origin} ${method} ${pathTemplate}`
    if (!origin || !approvedSet.has(origin) || !VALID_METHODS.has(method) || !pathTemplate.startsWith('/') || seen.has(routeKey)) return
    seen.add(routeKey); out.push({ routeKey, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true })
  }
  for (const ep of catalogs.graphqlEndpoints) addOp(ep.origin, 'POST', ep.endpoint)
  for (const op of catalogs.openApiOperations) addOp(op.serviceOrigin, op.method, op.path)
  for (const dep of catalogs.apiDependencies) for (const [spec, origin] of [[dep.producer, dep.producerOrigin], [dep.consumer, dep.consumerOrigin]] as const) { const m = /^([A-Za-z]+)\s+(\/\S*)$/.exec(spec); if (m) addOp(origin, m[1]!, m[2]!) }
  return out
}

/** Seed ProxyGrid routes from discovered storage endpoints (paged up to MAX_V9_BOOTSTRAP_ENDPOINTS), OpenAPI specs, and approved origins. */ const V9_ROUTE_PAGE = 500, MAX_V9_BOOTSTRAP_ENDPOINTS = 5000
export function bootstrapV9Routes(storage: Store, run: Run): GridRoute[] {
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin), seen = new Set<string>(), routes: GridRoute[] = []
  const add = (r: GridRoute): void => { if (!seen.has(r.routeKey)) { seen.add(r.routeKey); routes.push(r) } }
  for (let offset = 0, page = storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset }); page.length > 0 && offset < MAX_V9_BOOTSTRAP_ENDPOINTS; offset += V9_ROUTE_PAGE, page = page.length < V9_ROUTE_PAGE ? [] : storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset })) for (const ep of page) { const origin = ep.origin.toLowerCase(), method = ep.method.toUpperCase(); add({ routeKey: `${origin} ${method} ${ep.pathTemplate}`, origin, method, pathTemplate: ep.pathTemplate, authSchemes: [], isMutation: MUTATION_METHODS.has(method), isAuthInfra: false, authoritative: true, ...(ep.pathTemplate.includes('#') ? { operationKey: `${method} ${ep.pathTemplate}` } : {}) }) } // C5-P1: paged (no silent 400-row truncation); `#gql:`/`#trpc:`/`#next-action:` routes keep their operation identity
  for (const r of extractOpenApiSpecRoutes(storage, run, approvedOrigins)) add(r)
  const covered = new Set(routes.map(r => r.origin))
  for (const rawOrigin of approvedOrigins) { const origin = rawOrigin.toLowerCase(); if (!covered.has(origin)) add({ routeKey: `${origin} GET /`, origin, method: 'GET', pathTemplate: '/', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }) }
  return routes
}

function mapPrivilegeTier(p: ResolvedPersona, elevated: boolean, multiTenant: boolean): GridPrincipal['privilegeTier'] {
  const handle = p.handle.trim().toLowerCase()
  if (handle === 'anon' || handle === 'anonymous') return 'anon'
  if (multiTenant && !elevated) return 'low'
  return (p.privilege === 'admin' || p.privilege === 'owner' || elevated) ? 'high' : 'low'
}

/** C5-P1 live persona scope: only HOME victim-tenant (matrix-sweep `victimOwner` tenant) high-privilege personas are withheld as arm-only (setup/control arms, never probe); cross-tenant owners (`org_b_owner` = matrix-sweep `crossAttacker`) and tenantless/unresolved admins keep the prior rule. */
export function splitV9PrincipalScope(authPrincipals: readonly GridPersonaPrincipal[]): { readonly allowedPrincipalIds: string[]; readonly armOnlyPrincipalIds: string[] } {
  const named = (t: string | undefined): string => { const n = (t ?? '').trim().toLowerCase().replace(/_/g, '-'); return n === 'unresolved' || n === 'public' ? '' : n }, victimId = resolveMatrixSweepActors(authPrincipals).victimOwner?.id // fail-closed: authoritative tenantIds only (never handle-parsed)
  const homeTenant = named(authPrincipals.find(p => p.id === victimId)?.tenantId), isCrossTenant = (p: GridPrincipal): boolean => Boolean(homeTenant && named(p.tenantId) && named(p.tenantId) !== homeTenant)
  const probeIds = authPrincipals.filter(p => p.authState === 'revoked' || p.multiTenant || p.privilegeTier !== 'high' || isCrossTenant(p)).map(p => p.id), allowedPrincipalIds = [...new Set(['anon', 'anonymous', ...(probeIds.length > 0 ? probeIds : authPrincipals.map(p => p.id))])]
  return { allowedPrincipalIds, armOnlyPrincipalIds: armOnlyPrincipalIdsOf(authPrincipals, allowedPrincipalIds) }
}
function bootstrapV9Personas(host: V9LiveSeamHost, run: Run, assignmentId: string): {
  personas: Map<string, ResolvedPersona>; principals: GridPrincipal[]; scopePolicy: ArmScopedPrincipalPolicy; secrets: NamedSecret[]; disposeClones: () => void
} {
  const resolved = resolveRunPersonas(host.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory }); custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>([...resolved.entries()].map(([handle, persona]) => {
    let usedUnscoped = false
    const cloned = cloneWorkerPersona(persona, assignmentId, (h, wid) => {
      const scoped = host.personaAuth.cloneSession(h, wid, run.id); if (scoped) return scoped
      const fb = host.personaAuth.cloneSession(h, wid); if (fb && !fb.runId) { usedUnscoped = true; return fb }
      fb?.dispose(); return null
    }, h => host.personaAuth.sessions.session(h, run.id) ?? (usedUnscoped ? host.personaAuth.sessions.session(h) : null), run.id)
    if (!cloned) return [handle, persona] as const
    clones.push(cloned.clone); return [handle, cloned.persona] as const
  }))
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    return { id: p.handle, tenantId: p.tenantRef?.trim() || cls.tenants[0] || 'unresolved', role: p.privilege || parseCanonicalRole(p.handle) || p.roleLabel?.trim() || 'member', privilegeTier: mapPrivilegeTier(p, cls.elevated, cls.multiTenant), authState: cls.revokedStale ? 'revoked' : 'active', multiTenant: cls.multiTenant, ...v9PersonaOriginScope(p) }
  })
  const hasAnon = authPrincipals.some(p => { const id = p.id.toLowerCase(); return id === 'anon' || id === 'anonymous' })
  const principals: GridPrincipal[] = hasAnon ? authPrincipals : [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }, ...authPrincipals]
  const { allowedPrincipalIds, armOnlyPrincipalIds } = splitV9PrincipalScope(authPrincipals)
  return { personas, principals, scopePolicy: { allowedPrincipalIds, ...(armOnlyPrincipalIds.length > 0 ? { armOnlyPrincipalIds } : {}), policyName: 'v9-live-run-scope', stage: 'option7' }, secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody), disposeClones: () => { for (const c of clones) c.dispose() } }
}

export type V9CsrfMode = 'auto' | 'omit'
export type V9EngineHttpRequest = EngineHttpRequest & { readonly csrfMode?: V9CsrfMode }
export interface V9WebSocketRequest {
  readonly origin: string; readonly path: string; readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>; readonly originHeader?: string; readonly principalId?: string
  readonly subprotocols?: readonly string[]; readonly sendMessages?: readonly string[]
  readonly maxFrames?: number; readonly maxBytes?: number; readonly timeoutMs?: number
}
export type V9WebSocketTransport = (req: V9WebSocketRequest) => Promise<BrokerWebsocketResult>
export interface V9WebSocketCapableBroker {
  executeWebSocket?(req: BrokerWebsocketRequest, grant: Grant, signal: AbortSignal): Promise<BrokerWebsocketResult>
  probeWebsocket?(req: BrokerWebsocketRequest, grant: Grant, signal: AbortSignal): Promise<BrokerWebsocketResult>
}

export interface V9EgressCtx {
  readonly host: V9LiveSeamHost; readonly run: Run; readonly assignmentId: string; readonly grant: Grant; readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics; readonly recordedExchanges: RecordedRequestExchange[]; readonly exchangeMeta: Map<string, HostExchangeCustodyMeta>
  readonly principalTiers: ReadonlyMap<string, GridPrincipal['privilegeTier']>; readonly deadlineMs: number; readonly breaker: HostTimeoutBreaker
  readonly personaLedger?: PersonaObjectLedger; readonly wireCatalog?: WireTemplateCatalog; readonly hostMintLedger?: HostCanaryMintRecord[]; readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly nonProbeArms?: Map<string, NonProbeArm> // host-side `http_send` setup/control arm tags: provenance only, never a verify terminal
}

const isCookieAuthPersona = (p: ResolvedPersona | undefined): boolean => Boolean(
  p && (p.authKind === 'cookie' || p.authKind === 'login' || p.headerName?.trim().toLowerCase() === 'cookie'
    || p.session?.headerType === 'cookie' || p.session?.headerName?.trim().toLowerCase() === 'cookie' || (p.session?.bundle?.cookies?.length ?? 0) > 0),
)
const hasHeaderCI = (h: Readonly<Record<string, string>>, targetLower: string): boolean => Object.keys(h).some(k => k.toLowerCase() === targetLower)

/** Engine request -> broker request (persona injection, default auto-CSRF + same-origin Origin/Referer on auth mutations unless `csrfMode: 'omit'`). */
export function toBrokerRequest(e: Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets'>, req: V9EngineHttpRequest, onRaw: (raw: RawResponseCapture) => void, timeoutMs?: number): { brokerReq: BrokerHttpRequest; usePersona: boolean } {
  const persona = req.principalId ? e.grant.personas?.get(req.principalId) : undefined, usePersona = Boolean(req.principalId && !req.capabilityId && persona), method = normalizeMethod(req.method)
  const headers: Record<string, string> = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !usePersona || !PERSONA_OWNED_HEADERS.has(k.toLowerCase())))
  assertV9BrokerAdmissible(e.grant.personas, req.origin, usePersona ? req.principalId : undefined, headers)
  const omitCsrf = req.csrfMode === 'omit', isAuthMutation = usePersona && MUTATION_METHODS.has(method)
  if (isAuthMutation && !omitCsrf) { const sameOrigin = URL.canParse(req.origin) ? new URL(req.origin).origin : req.origin.trim().replace(/\/+$/, ''); if (!hasHeaderCI(headers, 'origin')) headers.Origin = sameOrigin; if (!hasHeaderCI(headers, 'referer')) headers.Referer = `${sameOrigin}/` }
  return { usePersona, brokerReq: { origin: req.origin, method, pathAndQuery: buildPathAndQuery(req.path, req.query), headers, ...(req.body !== undefined ? { body: req.body } : {}), ...(usePersona && req.principalId ? { persona: req.principalId } : {}), ...(isAuthMutation && !omitCsrf && isCookieAuthPersona(persona) ? { csrfBind: true } : {}), ...(timeoutMs !== undefined && timeoutMs > 0 ? { timeoutMs } : {}), runId: e.run.id, assignmentId: e.assignmentId, scopeRevision: e.run.scopeRevision, secrets: e.secrets, onRawResponse: onRaw } }
}

/** Execute a scoped WebSocket request through `broker.executeWebSocket` (or `broker.probeWebsocket`) with persona admission + default same-origin `Origin`. */
export async function executeV9BrokerWebSocket(broker: V9WebSocketCapableBroker, grant: Grant, signal: AbortSignal, secrets: readonly NamedSecret[], req: V9WebSocketRequest): Promise<BrokerWebsocketResult> {
  const wsFn = typeof broker.executeWebSocket === 'function' ? broker.executeWebSocket.bind(broker) : typeof broker.probeWebsocket === 'function' ? broker.probeWebsocket.bind(broker) : null
  if (!wsFn) throw new Error('RequestBroker does not expose executeWebSocket or probeWebsocket.')
  const usePersona = Boolean(req.principalId && grant.personas?.has(req.principalId))
  const headers = Object.fromEntries(Object.entries(req.headers ?? {}).filter(([k]) => !usePersona || !PERSONA_OWNED_HEADERS.has(k.toLowerCase())))
  assertV9BrokerAdmissible(grant.personas, req.origin, usePersona ? req.principalId : undefined, headers)
  return wsFn({ origin: req.origin, pathAndQuery: buildPathAndQuery(req.path, req.query), originHeader: req.originHeader ?? req.origin, headers, ...(usePersona && req.principalId ? { persona: req.principalId } : {}), ...(req.subprotocols ? { subprotocols: [...req.subprotocols] } : {}), ...(req.sendMessages ? { sendMessages: [...req.sendMessages] } : {}), ...(req.maxFrames !== undefined ? { maxFrames: req.maxFrames } : {}), ...(req.maxBytes !== undefined ? { maxBytes: req.maxBytes } : {}), ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}), secrets }, grant, signal)
}

function createV9BrokerWebSocketTransport(e: V9EgressCtx): V9WebSocketTransport | null {
  const broker = e.host.broker as unknown as V9WebSocketCapableBroker
  if (typeof broker.executeWebSocket !== 'function' && typeof broker.probeWebsocket !== 'function') return null
  return async req => { assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs); return viaHostBreaker(e, req.origin, () => executeV9BrokerWebSocket(broker, e.grant, e.host.signal, e.secrets, { ...req, timeoutMs: req.timeoutMs ?? e.breaker.requestTimeoutMs })) }
}

/** Harvest parent entity ids from server-chosen redirect targets (3xx `Location`/`x-nextjs-redirect`, or followed same-origin `redirectPaths` on 2xx) via the shared ledger primitive. */
function ingestV9RedirectIds(e: V9EgressCtx, res: BrokerExchangeResult, ownerPersona: string, exchangeId: string): void {
  const followed = res.status < 300 && (res.redirectPaths?.length ?? 0) > 0 && (!res.finalOrigin || res.finalOrigin.toLowerCase() === res.origin.toLowerCase())
  if (!e.personaLedger || (res.status < 300 && !followed)) return
  const clean = (v: string): string => stripNamedSecrets(v, e.secrets), headers = Object.fromEntries(Object.entries(res.respHeaders).map(([k, v]) => [k, clean(v)]))
  harvestSeedRedirectIds(e.personaLedger, res.origin, ownerPersona, { status: res.status, exchangeId, headers, ...(followed ? { redirectPaths: res.redirectPaths!.map(clean), ...(res.finalPathAndQuery ? { finalUrl: clean(res.finalPathAndQuery) } : {}) } : {}) })
}

/** Persist one broker exchange; the engine-visible response carries ONLY broker-redacted body/headers. */
function recordV9Exchange(e: V9EgressCtx, req: EngineHttpRequest, usePersona: boolean, sent: Pick<BrokerHttpRequest, 'headers' | 'pathAndQuery'>, res: BrokerExchangeResult, raw: RawResponseCapture | null): EngineHttpResponse {
  const { host, run, assignmentId, secrets } = e; e.metrics.probesSent += 1
  const saved = host.storage.recordExchange({
    runId: run.id, assignmentId, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery,
    personaHandle: res.personaHandle ?? req.principalId ?? null, status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets,
  })
  host.storage.noteEndpointProbe({ runId: run.id, scopeRevision: run.scopeRevision, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, testedClass: 'v9_option7', source: 'surface_probe', status: res.status })
  // Host-only kernel trace keeps the raw capture (never model-visible); minting reads it via attachRawCapture.
  const traceBody = raw?.body ?? res.body, traceHeaders = { ...(raw?.headers ?? res.respHeaders) }
  const reqJson = hasDuplicateJsonKey(req.body) ? undefined : tryJson(req.body), respJson = decodeRecordedResponseJson(tryJson(traceBody), traceHeaders, traceBody, res.origin) // RSC Flight decoded ONCE at record time
  const principalTier = e.principalTiers.get((req.principalId ?? 'anon').trim().toLowerCase()) ?? null
  const { recorded, meta } = captureV9ExchangeCustody({
    exchangeId: saved.id, usePersona, principalId: req.principalId ?? null, principalTier, sentRequestHeaders: sent.headers ?? {}, capabilityId: req.capabilityId ?? null, credentialProvenance: e.credentialProvenance ?? null,
    sentPathAndQuery: sent.pathAndQuery, secrets,
    requestBody: req.body, requestJson: reqJson, responseBody: traceBody, responseJson: respJson,
    responseHeaders: traceHeaders, timestampMs: Date.now(), brokerResult: res,
  })
  e.exchangeMeta.set(saved.id, meta); if (req.arm) e.nonProbeArms?.set(saved.id, req.arm)
  e.recordedExchanges.push(recorded)
  if (res.status >= 200 && res.status < 400) { // 2xx | 3xx: SSR/form-action redirects (303 create, unfollowed 30x `Location`) feed ledger/catalog too
    const ownerPersona = res.personaHandle ?? req.principalId ?? 'anon', pRec = e.grant.personas?.get(ownerPersona)
    ingestV9RedirectIds(e, res, ownerPersona, saved.id)
    e.personaLedger?.ingestLiveResponse({ origin: res.origin, method: res.method, path: res.pathAndQuery, status: res.status, ownerPersona, ...(respJson !== undefined ? { responseJson: respJson } : { bodyText: res.body }), secrets })
    e.wireCatalog?.record({ origin: res.origin, method: res.method, path: res.pathAndQuery, requestHeaders: sent.headers ?? {}, ...(req.body !== undefined ? { requestBody: req.body } : {}), responseStatus: res.status, responseHeaders: res.respHeaders, responseBody: res.body, personaLabel: ownerPersona, secrets })
    registerBaselineIdsFromExchange(e.hostMintLedger, { exchangeId: saved.id, seq: e.recordedExchanges.length, method: res.method, status: res.status, pathAndQuery: res.pathAndQuery, requestHeaders: sent.headers, requestBody: req.body, responseJson: respJson, actorPersona: ownerPersona, actorTenant: pRec?.tenantRef ?? (pRec ? classifyPersonaMetadata(pRec).tenants[0] : null) })
  }
  return attachRawCapture({ status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: stripNamedSecrets(res.body, secrets), durationMs: res.durationMs,
    stateMutated: MUTATION_METHODS.has(res.method.toUpperCase()) && res.status >= 200 && res.status < 300 }, raw)
}

/** Per-host timeout breaker hooks (fail fast on quarantine; ONE `host.quarantined` event per trip), shared by live sends and browser navigations. */
const hostBreakerHooks = (e: V9EgressCtx): Parameters<typeof sendThroughHostBreaker>[2] => ({ aborted: () => e.host.signal.aborted, emitQuarantined: (msg, detail) => { try { e.host.storage.event(e.run.id, 'host.quarantined', msg, { assignmentId: e.assignmentId, ...detail }) } catch { /* ignore if closed */ } } })
const viaHostBreaker = <T>(e: V9EgressCtx, origin: string, send: () => Promise<T>): Promise<T> => sendThroughHostBreaker(e.breaker, origin, hostBreakerHooks(e), send)

export const createV9BrokerTransport = (e: V9EgressCtx): Option7HttpTransport => async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
  assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
  let raw: RawResponseCapture | null = null
  const { brokerReq, usePersona } = toBrokerRequest(e, req, r => { raw = r }, e.breaker.requestTimeoutMs)
  const res = await viaHostBreaker(e, req.origin, () => e.host.broker.executeHttp(brokerReq, e.grant, e.host.signal))
  return recordV9Exchange(e, req, usePersona, brokerReq, res, raw)
}

/** Synchronized burst through broker `executeRaceBurst` (kill switch, scope, tier/approval, rps, audit) + up-front request-budget charge. */
const createV9BrokerRaceTransport = (e: V9EgressCtx): Option7RaceTransport => async req => {
  assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
  const fresh = e.host.storage.run(e.run.id)
  unwrapOrThrow(evaluateRequestBudget({ label: 'race_burst', count: req.count, spentRequests: fresh.spentRequests, budgetRequests: fresh.budgetRequests }), rejection => new BrokerDenied(rejection.message))
  const raws: Array<RawResponseCapture | null> = Array.from({ length: req.count }, () => null)
  const built = raws.map((_, i) => toBrokerRequest(e, req, r => { raws[i] = r }, req.timeoutMs ?? e.breaker.requestTimeoutMs))
  const { results } = await viaHostBreaker(e, req.origin, () => e.host.broker.executeRaceBurst(built.map(b => b.brokerReq), e.grant, e.host.signal))
  return results.map((res, i) => recordV9Exchange(e, req, built[i]?.usePersona ?? false, built[i]?.brokerReq ?? { headers: {}, pathAndQuery: res.pathAndQuery }, res, raws[i] ?? null))
}

function makeLocalVerifyBackend(base: WorkerBackend | undefined, allowLocalLab: boolean): WorkerBackend | null {
  if (!allowLocalLab || process.env.KOVO_ALLOW_LOCAL_LAB !== '1') return base ?? null
  const emptyAst = (r: { engine: 'opengrep' | 'ast-grep'; repo: string; file: string; startLine: number; endLine: number }) =>
    ({ verified: false, engine: r.engine, repo: r.repo, file: r.file, startLine: r.startLine, endLine: r.endLine, matchedLines: [] as number[], codeExcerpt: '', matchCount: 0, durationMs: 1 })
  return {
    run: (job, sig, opts) => base ? base.run(job, sig, opts) : Promise.resolve({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
    async openSession(assignmentId, signal, opts) {
      const inner = base ? await base.openSession(assignmentId, signal, opts) : null
      if (inner?.verifyScript) return inner
      const mountDir = opts?.rpcMountDir?.trim()
      return {
        stage: inner ? inner.stage.bind(inner) : (async n => `/evidence/${n}`), exec: inner ? inner.exec.bind(inner) : (async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} })),
        analyze: inner ? inner.analyze.bind(inner) : (async () => ({ ok: true })), sast: inner ? inner.sast.bind(inner) : (async r => ({ repo: r.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 })),
        runScript: inner ? inner.runScript.bind(inner) : (async r => ({ runtime: r.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false })),
        verifyStaticAst: inner ? inner.verifyStaticAst.bind(inner) : (async r => emptyAst(r)), close: inner ? inner.close.bind(inner) : (async () => undefined),
        ...(mountDir ? { verifyScript: async (req: VerifyScriptRequest, opSignal: AbortSignal): Promise<VerifyScriptResult> => {
          const exec = await runCandidateLocally({ name: `${assignmentId}-v9.ts`, runtime: 'ts', code: req.code, ...(req.title ? { title: req.title } : {}) }, { socketPath: join(mountDir, VERIFY_RPC_SOCKET_NAME), tokenPath: join(mountDir, VERIFY_RPC_TOKEN_NAME), contextPath: join(mountDir, VERIFY_RPC_CONTEXT_NAME), nonce: req.nonce, sdkDir: SDK_DIR, timeoutMs: req.timeoutMs ?? 60_000, signal: opSignal })
          return { runtime: 'ts', exitCode: exec.exitCode, result: exec.result, stdout: exec.stdout, stderr: exec.stderr, durationMs: exec.durationMs, timedOut: exec.timedOut === true }
        } } : {}),
      }
    },
    verifyStaticAst: (id, req, sig) => base ? base.verifyStaticAst(id, req, sig) : Promise.resolve(emptyAst(req)),
  }
}

export function vulnClassForInvariant(invariant: SecurityInvariant, draft: CompiledReplayDraft, isMultiTenantActor: boolean, personaMetadata: readonly PersonaMetadataInput[] = []): string {
  if (draft.causalEdges.some(e => e.kind === 'derived_crypto_binding')) return 'webhook_forgery'
  const authzInvariant = invariant.kind === 'tenant_isolation' || (invariant.kind === 'privilege_boundary' && draft.hops.length >= 2)
  const authzClass = authzInvariant ? (isMultiTenantActor ? 'cross_tenant_data_access' : ownerSetupVulnClass(draft, personaMetadata)) : undefined // Audit #8 D2: 2-persona owner→attacker
  if (authzClass) return authzClass
  if (invariant.kind === 'state_conservation') return 'economic_conservation'
  if (invariant.kind === 'credential_revocation') return 'temporal_revocation'
  if (invariant.kind === 'trust_boundary_forgery') return 'cryptographic_scope_replay'
  if (invariant.kind === 'input_execution_safety') return 'injection'
  return draft.terminal.impactTier === 'privileged_state_mutation' ? 'privilege_escalation' : 'broken_access_control'
}

export function persistConfirmedKernelFinding(input: {
  storage: Store; run: Run; assignment: Assignment; draft: CompiledReplayDraft; vulnClass: string
  reason: string; script: string; receiptRow: ReplayProofReceiptRow; exchangeIds: string[]; secrets: readonly NamedSecret[]; coverage: V9CoverageLedger
  /** D4: host-recorded request headers of the terminal probe hop (restores the exact anon sentinel on the persisted probe step). */
  terminalSentHeaders?: Readonly<Record<string, string>>
  /** Kernel replay transcript: cited `gx-*` exchanges are persisted to `broker_exchanges` and the receipt display IDs remapped. */
  transcript?: readonly ReplayTranscriptExchange[]
}): string {
  const { storage, run, assignment, draft, script, secrets } = input
  const origin = draft.terminal.origin, shape = kernelReceiptShape(input.receiptRow, draft.hops.map(h => h.personaId)) // all-anonymous proof → missing_authentication (CWE-306), never BOLA
  const vulnClass = kernelFindingVulnClass({ vulnClass: input.vulnClass, hopActors: shape.hopActors, method: draft.terminal.method, path: draft.terminal.path, exchanges: input.transcript ?? [] })
  const asset = run.candidates.find(c => c.origin.toLowerCase() === origin.toLowerCase()) ?? run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]!
  const findingId = randomUUID()
  const attribution = agentProofAttribution(vulnClass)
  const linked = linkReceiptExchangeIds(input.receiptRow, input.transcript ?? [], ex => storage.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, ...brokerExchangeRowInput(ex), secrets }).id)
  const receiptRow = linked.row, exchangeIds = [...new Set([...receiptRow.receipt.exchangeIds.filter(id => linked.persistedIds.includes(id)), ...input.exchangeIds])] // replay pair (control first), then exploration
  const story = composeKernelFindingNarrative({ vulnClass, attribution, method: draft.terminal.method, path: draft.terminal.path, ...shape, exchanges: input.transcript ?? [] })
  const artifact = storage.addArtifact(run, assignment, 'replay', `v9 kernel-verified · ${draft.terminal.method} ${draft.terminal.path}`,
    JSON.stringify({ vulnClass, terminal: draft.terminal, causalEdges: draft.causalEdges, receipt: receiptRow, exchangeIds, kernelReason: input.reason }, null, 2), `v9-verify:${findingId}`, secrets)
  const proofRecord: AgentScriptProofRecord = { replaySpecId: '', findingId, verdict: 'confirmed', runtime: 'ts',
    scriptSha256: createHash('sha256').update(script).digest('hex'), artifactId: artifact.id, receipt: receiptRow, createdAt: Date.now() }
  const origins = [...new Set([origin, ...draft.hops.map(h => h.origin)])]
  const terminalStepId = draft.hops[draft.hops.length - 1]?.hopId
  const replaySpec = terminalStepId && input.terminalSentHeaders
    ? preserveAnonSentinelOnProbeSteps(draft.replaySpec, new Map([[terminalStepId, input.terminalSentHeaders]]))
    : draft.replaySpec
  const specRow = storage.createReplaySpec(run, assignment, findingId, replaySpec, origins, { initialAttemptCount: 1, verifiedInline: true, proof: proofRecord })
  const finding: Finding = {
    id: findingId, origin, title: story.title, status: 'confirmed', severity: draft.terminal.impactTier === 'privileged_state_mutation' ? 'high' : 'medium',
    reason: redact(story.reason, secrets), remediation: redact(story.remediation, secrets), impact: redact(story.impact, secrets), recheck: redact(story.recheck, secrets),
    category: attribution.category, cwe: attribution.cwe, confidence: 'high', verification: story.verification,
    verificationTier: 'runtime_confirmed', findingKind: draft.hops.length >= 2 ? 'multi_step_chain' : undefined,
    replaySpecId: specRow.id, exchangeIds: exchangeIds.slice(0, 16), evidenceIds: [artifact.id], scopeRevision: run.scopeRevision,
  }
  storage.upsertChainFinding(run, asset.id, finding, specRow.id, origins)
  input.coverage.report({ origin, category: attribution.category, status: 'reported', summary: finding.title, linkedFindingId: findingId,
    route: `${draft.terminal.method.toUpperCase()} ${draft.terminal.path.split('?')[0]}`, exchangeIds: finding.exchangeIds ?? [] })
  return findingId
}

const PUBLIC_TERMINAL_VETO_CODES: ReadonlySet<string> = new Set(['victim_setup_idor_public_route', 'public_route_or_anon_canary_leak', 'public_access_veto'])
const toSingleReceiptRow = (r: { vulnClass: string; target: ReplayProofReceiptRow['receipt']['target']; exchangeIds: string[]; oobEventIds: string[]; browserTraceIds: string[]; claimedDelta: string }, v: { confirmed: boolean; vulnClass: string; rule: string; reason: string; observed: string; expected: string }): ReplayProofReceiptRow =>
  ({ receipt: { vulnClass: r.vulnClass, target: r.target, exchangeIds: r.exchangeIds, oobEventIds: r.oobEventIds, browserTraceIds: r.browserTraceIds, claimedDelta: r.claimedDelta }, verification: { confirmed: v.confirmed, vulnClass: v.vulnClass, rule: v.rule, reason: v.reason, observed: v.observed, expected: v.expected } })

export function createV9KernelVerifier(
  host: V9LiveSeamHost, run: Run, assignment: Assignment, grant: Grant, secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics, recordedExchanges: RecordedRequestExchange[], coverage: V9CoverageLedger,
  opts?: { readonly hostMintLedger?: readonly HostCanaryMintRecord[]; readonly hostRolePremises?: readonly IntraTenantRolePremise[]; readonly credentialProvenance?: CredentialProvenanceStore; readonly choreography?: LiveChoreographySeam; readonly nonProbeArms?: ReadonlyMap<string, NonProbeArm> }, // choreography: KOVO_V11_CONTROL_CHOREOGRAPHY live broker + route-catalog K3 witnesses
): Option7Verifier & VerifyChainPreflightSink {
  const project = host.storage.project(run.projectId)
  const verifyBackend = makeLocalVerifyBackend(host.backend, project.environment === 'local-lab')
  const targetOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const personaMetadata: PersonaMetadataInput[] = [...(grant.personas?.values() ?? [])].map(p => ({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef }))
  const compositeOpts = buildCompositeVerifyOptionsFromGrant(grant), personaOriginScopes = v9PersonaOriginScopesFromGrant(grant)
  const allowedPersonas: string[] = [...new Set([...(compositeOpts?.attackerPersonas ?? [...(grant.personas?.keys() ?? [])]), ...(compositeOpts?.dualTenantAbacPersonas ?? [])])]
  const onPreflightReject = (ev: VerifyChainPreflightRejectEvent): void => {
    try { host.storage.event(run.id, 'v9.option7.verify_result', `v9 verify_chain rejected on ${ev.assetId}: ${ev.failedStage}`, { assetId: ev.assetId, ...(ev.terminalExchangeId ? { terminalExchangeId: ev.terminalExchangeId } : {}), verified: false, outcome: 'rejected', failedStage: ev.failedStage, rejectedBy: ev.rejectedBy, errorCode: ev.errorCode, ...(ev.oracleId ? { oracleId: ev.oracleId } : {}) }) } catch { /* ignore */ }
  }
  const verifier: Option7Verifier & VerifyChainPreflightSink = async request => {
    const { draft, asset, invariant } = request, draftTermId = draft.terminal.hostExchangeId ?? draft.terminal.exchangeId // exact host id when threaded
    const hints = (request as { readonly oracleHints?: VerifyChainOracleHints }).oracleHints
    const isDirectTenancy = hints?.oracle === 'tenancy_canary' || hints?.oracle === 'intra_tenant_rbac_bfla'
    const actorHandle = draft.hops[draft.hops.length - 1]?.personaId
    const actorMeta = personaMetadata.find(p => p.handle === actorHandle)
    const isMultiTenant = actorMeta ? classifyPersonaMetadata(actorMeta).multiTenant : false
    let vulnClass = vulnClassForInvariant(invariant, draft, isMultiTenant, personaMetadata)
    const matched = isDirectTenancy && hints?.terminalExchangeId
      ? { exchangeIds: [hints.terminalExchangeId], terminalExchangeId: hints.terminalExchangeId }
      : matchHostExchangeIds(draft, recordedExchanges, vulnClass, { victimSetup: isVictimSetupDraft(draft) })
    if (vulnClass === 'temporal_revocation' && !('revocationExchangeId' in matched && matched.revocationExchangeId)) vulnClass = draft.terminal.impactTier === 'privileged_state_mutation' ? 'privilege_escalation' : 'broken_access_control'
    let scriptReason: string | undefined, kernelRan = false, gap: V9VerifyGap = 'v9_kernel_rejected', scopeWarnings: string[] = [], kernelVerdict: { reason?: string | null; rejectedBy?: string | null; compositeFailedStage?: string | null } = {}, oracleId: LiveTenancyOracleId | undefined, missingFact: string | null = null, choreo: Record<string, string | number | boolean> | null = null, preAdj: { readonly scriptReason?: string; readonly kernelVerdict: typeof kernelVerdict; readonly oracleId?: LiveTenancyOracleId; readonly missingFact: string | null } | null = null // preAdj: first single-hop HostTranscriptAdjudicator rejection (authoritative typed single-hop verdict)
    const clean = (raw?: string): string | undefined => (raw ? redact(raw, secrets).slice(0, 240) : undefined)
    const finish = (verified: boolean, rawReason: string, evidence?: Record<string, string | number | boolean>) => {
      const cleanReason = clean(rawReason) ?? 'no confirmed receipt', sReason = clean([scriptReason, ...(verified ? [] : scopeWarnings)].filter(Boolean).join(' | ')), terminalExchangeId = hints?.terminalExchangeId ?? matched.terminalExchangeId ?? draftTermId
      const rejectCodes = verified ? null : classifyV9VerifyRejection({ gap, kernelReason: kernelVerdict.reason, kernelRejectedBy: kernelVerdict.rejectedBy }) // enum-safe failedStage/rejectedBy, never reason text
      try { host.storage.event(run.id, 'v9.option7.verify_result', `v9 verify_chain ${verified ? 'confirmed' : 'rejected'} on ${asset.assetId}: ${cleanReason}`, { assetId: asset.assetId, terminalExchangeId, verified, outcome: verified ? 'confirmed' : 'rejected', ...(oracleId ? { oracleId } : {}), reason: cleanReason, ...(rejectCodes ?? {}), ...(kernelVerdict.compositeFailedStage ? { compositeFailedStage: kernelVerdict.compositeFailedStage } : {}), ...(sReason ? { scriptReason: sReason } : {}), ...(scopeWarnings.length ? { personaScopeWarnings: scopeWarnings.map(w => redact(w, secrets)) } : {}), ...(!verified && missingFact ? { missingFacts: [missingFact] } : {}), ...(choreo ?? {}), invariant: invariant.kind, hopCount: draft.hops.length }) } catch { /* ignore */ }
      const termEx = kernelRan ? recordedExchanges.find(ex => ex.exchangeId === terminalExchangeId && ex.origin.toLowerCase() === draft.terminal.origin.toLowerCase()) : undefined
      if (!verified) coverage.report({ origin: draft.terminal.origin, category: agentProofAttribution(vulnClass).category, route: `${draft.terminal.method.toUpperCase()} ${draft.terminal.path.split('?')[0]}`, summary: `Option 7 v9 verify_chain rejected a ${vulnClass} candidate: ${cleanReason}`, ...(termEx ? { status: 'no_issue_found', exchangeIds: [termEx.exchangeId] } : { status: 'needs_follow_up', proofGapReason: gap }) })
      return { verified, reason: verified ? rawReason : `Confirmation kernel rejected candidate draft (${cleanReason}).`, ...(sReason ? { scriptReason: sReason } : {}), ...(evidence || choreo || rejectCodes ? { evidence: { ...choreo, ...evidence, ...(!verified && missingFact ? { missingFact } : {}), ...(rejectCodes ? { rejectClass: gap === 'v9_kernel_rejected' ? 'kernel_semantic' : 'glue_preflight', failedStage: rejectCodes.failedStage } : {}) } } : {}) }
    }
    const runHostAdjudicator = async (targetOracle: LiveTenancyOracleId) => { // typed missing-fact rejects auto-choreograph controls + K3 witnesses through the live broker (flag-gated)
      const effectiveTermId = hints?.terminalExchangeId ?? matched.terminalExchangeId ?? draftTermId, choreoArgs = opts?.choreography?.argsFor(effectiveTermId, draft.terminal.origin, targetOracle, draft.terminal.path) ?? null
      const adjIn = { oracleHint: targetOracle, ...(hints?.mode ? { mode: hints.mode } : {}), recordedExchanges, personas: grant.personas ?? new Map(), terminalExchangeId: effectiveTermId, ...(hints?.ownerExchangeId ? { ownerExchangeId: hints.ownerExchangeId } : {}), ...(hints?.controlExchangeId ? { controlExchangeId: hints.controlExchangeId } : {}), ...(opts?.hostMintLedger ? { hostMintLedger: opts.hostMintLedger } : {}), ...(opts?.hostRolePremises ? { hostRolePremises: opts.hostRolePremises } : {}), credentialProvenance: opts?.credentialProvenance ?? null }, out = choreoArgs ? await adjudicateTranscriptWithChoreography({ ...adjIn, ...choreoArgs }) : adjudicateTranscript(adjIn)
      oracleId = targetOracle; kernelRan = true; vulnClass = out.vulnClass; if (out.autoChoreographed) choreo = { autoChoreographed: true, choreographedExchanges: Number(out.evidence.choreographedExchanges ?? 0), choreographedSteps: (out.choreographedSteps ?? []).join(',').slice(0, 240), ...(out.evidence.k3LatticeWitnessConfirmed === true ? { k3LatticeWitnessConfirmed: true } : {}) }
      if (out.confirmed && out.receiptRow) {
        const probeEx = recordedExchanges.find(x => x.exchangeId === effectiveTermId)
        const persistDraft: CompiledReplayDraft = draft.replaySpec ? draft : { ...draft, replaySpec: buildMinimalTenancyReplaySpec({ origin: probeEx?.origin ?? draft.terminal.origin, method: probeEx?.method ?? draft.terminal.method, pathAndQuery: probeEx?.pathAndQuery ?? draft.terminal.path, persona: probeEx?.persona ?? draft.hops[draft.hops.length - 1]?.personaId, headers: probeEx?.requestHeaders, body: probeEx?.requestJson ?? probeEx?.requestBody, oracle: targetOracle, reason: out.reason }) }
        const findingId = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, draft: persistDraft, vulnClass: out.vulnClass, reason: out.reason, script: `// host adjudicator: ${out.oracleId} (${out.operationKey ?? draft.terminal.path})`, receiptRow: out.receiptRow, exchangeIds: out.exchangeIds.length > 0 ? [...out.exchangeIds] : matched.exchangeIds, secrets, coverage, terminalSentHeaders: probeEx?.requestHeaders })
        metrics.confirmedPersisted += 1; scriptReason = out.reason
        return finish(true, out.reason, { findingId, ...out.evidence })
      }
      scriptReason = out.reason; gap = 'v9_kernel_rejected'; missingFact = out.missingFact; kernelVerdict = { reason: out.rejectedBy ?? 'oracle_rejected', rejectedBy: targetOracle }; return null
    }
    const termArm = opts?.nonProbeArms?.get(hints?.terminalExchangeId ?? matched.terminalExchangeId ?? draftTermId); if (termArm) { gap = 'v9_no_matched_host_exchanges'; return finish(false, `non_probe_arm_terminal: the cited terminal is ${termArm}-arm traffic (never violation evidence); cite an attacker probe exchange`) }
    if (isDirectTenancy && hints?.oracle) return (await runHostAdjudicator(hints.oracle)) ?? finish(false, scriptReason ?? 'no confirmed receipt')
    // Single-hop drafts (incl. `oracle: null`) adjudicate FIRST via HostTranscriptAdjudicator over every applicable authz oracle (transcript-evidenced, then vuln-class); composite-receipt is reserved for >=2-hop chains: the first adjudicator rejection is FINAL (no fallthrough to a 1-hop composite) unless an owner-setup hop makes a 2-hop victim-setup composite.
    const singleHop = !isGenuineMultiHopDraft(draft), legacyDirect = draft.causalEdges.length === 0 && (invariant.kind === 'tenant_isolation' || invariant.kind === 'privilege_boundary'), hintClass = bugClassFromVulnClassHint(vulnClass), hintOracle: LiveTenancyOracleId | null = hintClass === 'authz_tenancy' ? 'tenancy_canary' : hintClass === 'authz_rbac' ? 'intra_tenant_rbac_bfla' : null
    const evidencedOracle = singleHop && (legacyDirect || hintOracle) ? selectSecondaryTenancyOracle(recordedExchanges, grant.personas ?? new Map(), matched.terminalExchangeId, opts?.hostMintLedger) : null
    for (const directOracle of singleHop ? [...new Set([evidencedOracle, hintOracle])] : []) {
      const directRes = directOracle ? await runHostAdjudicator(directOracle) : null; if (directRes) return directRes; if (!directOracle) continue
      preAdj ??= { ...(scriptReason ? { scriptReason } : {}), kernelVerdict, ...(oracleId ? { oracleId } : {}), missingFact }; if (legacyDirect && directOracle === evidencedOracle && (kernelVerdict.reason === 'public_access_veto' || kernelVerdict.reason === 'cross_tenant_denial_not_role_premise' || kernelVerdict.reason === 'missing_role_restriction_premise')) break; oracleId = undefined; kernelRan = false; scriptReason = undefined; kernelVerdict = {}; missingFact = null
    }
    if (preAdj && !isVictimSetupDraft(draft)) { ({ scriptReason, kernelVerdict, oracleId, missingFact } = preAdj); kernelRan = true; gap = 'v9_kernel_rejected'; return finish(false, scriptReason ?? 'no confirmed receipt') }
    if (verifyBackend && recordedExchanges.length > 0 && matched.exchangeIds.length > 0) {
      const setupOwner = isVictimSetupDraft(draft) ? draft.hops.slice(0, -1).find(h => isNamedPersona(h.personaId) && h.personaId !== actorHandle)?.personaId : undefined
      const termRec = recordedExchanges.find(x => x.exchangeId === matched.terminalExchangeId)
      const effAllowed = allowedPersonasForV9Verify({ baseAllowedPersonas: allowedPersonas, grant, vulnClass, ownerPersonaHandle: setupOwner, terminalPath: draft.terminal.path, terminalResponseJson: termRec?.responseJson })
      const termAllowedPersonas = effAllowed.filter(h => v9PersonaAdmitsOrigin(personaOriginScopes, h, draft.terminal.origin))
      const derivedRaw = buildDerivedCryptoVerifyScript({ draft, recordedExchanges, matchedExchangeIds: matched.exchangeIds, controlExchangeId: matched.controlExchangeId, vulnClass, allowedPersonas: termAllowedPersonas })
      const derivedScript = derivedRaw ? scopeV9ScriptPersonas(derivedRaw, draft.terminal.origin, personaOriginScopes).script : null
      const termHopP = draft.hops[draft.hops.length - 1]?.personaId, attackerPersona = isNamedPersona(termHopP) ? termHopP : [...draft.hops].reverse().find(h => isNamedPersona(h.personaId))?.personaId
      let compileExchanges = recordedExchanges, readbackExchangeId = matched.readbackExchangeId
      if (!derivedScript && vulnClass === 'economic_conservation' && !readbackExchangeId) {
        const rbDesc = draft.terminal.readbacks.postMutation ?? draft.terminal.readbacks.preMutation, rbReq = rbDesc?.request
        if (rbReq) {
          const existingRb = (rbDesc?.hostExchangeId ? recordedExchanges.find(ex => ex.exchangeId === rbDesc.hostExchangeId && ex.status >= 200 && ex.status < 300) : undefined) ?? recordedExchanges.find(ex => ex.origin.toLowerCase() === rbReq.origin.toLowerCase() && ex.method.toUpperCase() === rbReq.method.toUpperCase() && ex.pathAndQuery.split('?')[0] === rbReq.path.split('?')[0] && ex.status >= 200 && ex.status < 300)
          if (existingRb) readbackExchangeId = existingRb.exchangeId
          else { readbackExchangeId = `v9-synth-rb-${randomUUID().slice(0, 8)}`; compileExchanges = [...recordedExchanges, { exchangeId: readbackExchangeId, origin: rbReq.origin, method: rbReq.method, pathAndQuery: rbReq.path, ...(rbReq.personaId ?? attackerPersona ? { persona: rbReq.personaId ?? attackerPersona } : {}), status: 200, timestampMs: Date.now() }] }
        }
      }
      const compiled = derivedScript ? null : compileV9TraceScript({ draft, matched, vulnClass, compileExchanges, ...(readbackExchangeId ? { readbackExchangeId } : {}), allowedPersonas: effAllowed, personaMetadata, personaOriginScopes })
      const script = derivedScript ?? compiled?.script; scopeWarnings = compiled?.warnings ?? []
      if (!script) { scriptReason = compiled?.reason ?? 'compile: failed'; gap = 'v9_kernel_compile_failed' }
      else {
        try {
          const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory }), orderedOrigins = [draft.terminal.origin, ...targetOrigins.filter(o => o.toLowerCase() !== draft.terminal.origin.toLowerCase())]
          const ownerEntry = setupOwner ? grant.personas?.get(setupOwner) : undefined, targetTenant = isCrossTenantOwnerAuthzClass(vulnClass) ? ((ownerEntry ? resolvePersonaCrossTenant(ownerEntry) : (setupOwner ? resolvePersonaCrossTenant({ handle: setupOwner }) : null)) ?? extractTargetTenantFromExchange({ pathAndQuery: draft.terminal.path, responseJson: termRec?.responseJson })) : null
          const callCompositeOpts = targetTenant ? buildCompositeVerifyOptionsFromGrant(grant, { vulnClass, targetTenant }) : compositeOpts
          const proof = await runAgentScriptProof({ script, runtime: 'ts', title: `v9 ${vulnClass}`, broker: host.broker, grant, backend: verifyBackend, runId: run.id, assignmentId: assignment.id, targetOrigins: orderedOrigins, signal: host.signal, canaryBroker: host.canaryBroker, capabilityVault: custody.vault, ...(callCompositeOpts ? { compositeVerifyOptions: callCompositeOpts } : {}) })
          kernelRan = true
          const comp = proof.compositeReceipt?.verification.confirmed === true && (!preAdj || proof.compositeReceipt.verification.hopCount >= 2) ? proof.compositeReceipt : null
          const single = !preAdj && proof.receipt?.verification.confirmed === true ? proof.receipt : null // after an adjudicator rejection only a >=2-hop composite may confirm
          const adj = comp || single || preAdj ? null : adjudicateScriptProofTranscript({ proof, runId: run.id, personas: grant.personas ?? new Map(), vulnClassHint: vulnClass, ...(opts ?? {}) }) ?? (singleHop && proof.compositeReceipt && (proof.hostTranscript?.entries?.length ?? 0) > 0 ? { ...adjudicateTranscript({ hostTranscript: proof.hostTranscript, runId: run.id, personas: grant.personas ?? new Map(), vulnClassHint: vulnClass, ...(opts ?? {}) }), trigger: 'single_boundary_composite' as const } : null)
          if ((proof.verdict.confirmed && (comp || single)) || (adj?.confirmed && adj.receiptRow)) {
            const receiptRow = comp ? serializeCompositeProofReceiptRow(comp, single) : single ? toSingleReceiptRow(single.receipt, single.verification) : adj!.receiptRow!
            const reason = comp?.verification.reason ?? single?.verification.reason ?? adj?.reason ?? proof.verdict.detail ?? 'Kernel confirmed.'
            const findingId = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, draft, vulnClass: comp?.receipt.terminalVulnClass ?? adj?.vulnClass ?? vulnClass, reason, script, receiptRow, exchangeIds: matched.exchangeIds, secrets, coverage, terminalSentHeaders: recordedExchanges.find(x => x.exchangeId === matched.terminalExchangeId)?.requestHeaders, transcript: replayTranscriptExchangesOf(proof) })
            metrics.confirmedPersisted += 1; scriptReason = reason
            return finish(true, reason, { findingId, kernelConfirmed: true, composite: Boolean(comp), ...(adj ? { adjudicated: adj.trigger } : {}) })
          }
          scriptReason = adj?.reason ?? proof.compositeReceipt?.verification.reason ?? proof.receipt?.verification.reason ?? proof.verdict.detail ?? proof.verdict.reason
          const adjCodes = adj ? scriptAdjudicationRejectCodes(adj) : null; kernelVerdict = adjCodes ? { reason: adjCodes.failedStage, rejectedBy: adjCodes.rejectedBy, compositeFailedStage: null } : { reason: proof.verdict.reason, rejectedBy: proof.verdict.rejectedBy, compositeFailedStage: proof.compositeReceipt?.verification.failedStage ?? null }
          const cv = singleHop && proof.compositeReceipt?.verification.failedStage === 'terminal_impact' ? proof.compositeReceipt.verification : undefined, vetoCode = [cv?.rejectedBy, cv?.reason.split(':')[0]?.trim()].find(c => c && PUBLIC_TERMINAL_VETO_CODES.has(c)) // a definitive public-ness veto from the terminal oracle outranks a softer re-judgment
          if (vetoCode) { scriptReason = cv?.reason; kernelVerdict = { reason: vetoCode, rejectedBy: 'terminal_oracle', compositeFailedStage: null }; missingFact = null }
          else if (!adj && ((singleHop && proof.compositeReceipt) || proof.verdict.reason === 'claims_missing')) { if (preAdj) ({ scriptReason, kernelVerdict, oracleId, missingFact } = preAdj); else if (proof.verdict.reason === 'claims_missing') gap = 'v9_no_recorded_exchanges'; else kernelVerdict = { reason: 'transcript_adjudication_rejected', rejectedBy: 'host_transcript_adjudicator', compositeFailedStage: null } } else missingFact = adj?.missingFact ?? missingFact
        } catch (err) {
          if (err instanceof BudgetExceededError || host.signal.aborted) throw err
          scriptReason = `script proof error: ${err instanceof Error ? err.message : String(err)}`; gap = 'v9_kernel_script_error'
        }
      }
    } else {
      scriptReason = !verifyBackend ? 'no verify backend' : recordedExchanges.length === 0 ? 'no recorded exchanges' : 'no matched host exchanges'
      gap = !verifyBackend ? 'v9_no_verify_backend' : recordedExchanges.length === 0 ? 'v9_no_recorded_exchanges' : 'v9_no_matched_host_exchanges'
    }
    return finish(false, scriptReason ?? 'no confirmed receipt')
  }
  verifier.onPreflightReject = onPreflightReject
  return verifier
}

export const V9_MODEL_REQUIRED_CODE = 'V9_MODEL_REQUIRED'

/** Fail fast (never a silent legacy-v8 fallback) when a live v9 run has no model profile: one `v9.option7.unconfigured` event + throw. */
export function assertV9ModelConfigured(storage: Pick<Store, 'event'>, run: Pick<Run, 'id'>, profiles: readonly ResolvedModelProfile[]): void {
  if (resolveProfilePoolForRole('tactical', profiles).length > 0) return
  const message = `${V9_MODEL_REQUIRED_CODE}: Option 7 v9 needs an enabled model profile (tactical role); configure an AI model provider in Settings, or run with --no-llm for the deterministic floor.`
  try { storage.event(run.id, 'v9.option7.unconfigured', message, { code: V9_MODEL_REQUIRED_CODE, role: 'tactical', enabledProfiles: profiles.filter(p => p.enabled).length }) } catch { /* ignore if closed */ }
  throw new Error(message)
}

/** Build the complete live Option 7 v9 execution seam for an authorized `Execution` run (throws `V9_MODEL_REQUIRED` without a model). */
export function buildV9LiveSeam(host: V9LiveSeamHost, run: Run): V9Option7ExecutionSeam {
  const startedAt = Date.now(), maxDurationMs = effectiveDurationMs(run, host.maxDurationMs), deadlineMs = computeV9DeadlineMs(startedAt, maxDurationMs)
  const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt, terminationReason: 'completed' }
  assertV9ModelConfigured(host.storage, run, host.profiles)
  const pool = resolveProfilePoolForRole('tactical', host.profiles)
  markV9InvestigationPhase(host, run)
  const rounds = createV9RoundTracker(host.storage, run.id); rounds.observe(0)

  const approvedCandidateOrigins = [...new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))]
  const approvedOrigins = [...new Set(approvedCandidateOrigins.map(o => o.toLowerCase()))]
  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]
  const primaryOrigin = approvedOrigins[0] ?? primaryAsset?.origin ?? 'http://127.0.0.1'
  const assignment = host.storage.makeWorker(run, 'investigation', primaryAsset, 'Option 7 v9 Engine', 'Execute the v9 Option 7 dynamic asset triage, proxy grid, and confirmation-kernel verification sweep.')
  let releaseLiveClaim: (() => void) | null = null
  try { releaseLiveClaim = host.claimLiveAssignment?.(assignment) ?? null; if (releaseLiveClaim) host.storage.updateWorker(assignment.id, { status: 'running' }) } catch { /* ignore if closed */ }
  const { personas, principals, scopePolicy, secrets, disposeClones } = bootstrapV9Personas(host, run, assignment.id)
  const runtimeCatalogs = loadPhase0RuntimeCatalogsFromStorage(host.storage, run.id)
  const routes = mergePhase0CatalogRoutes(bootstrapV9Routes(host.storage, run), runtimeCatalogs, approvedOrigins), grant = buildV9Grant(host, run, assignment.id, personas, secrets)
  const recordedExchanges: RecordedRequestExchange[] = [], exchangeMeta = new Map<string, HostExchangeCustodyMeta>(), nonProbeArms = new Map<string, NonProbeArm>(), credentialProvenance = new CredentialProvenanceStore() // ONE run store: World Builder + verifier + adjudicator
  const principalTiers = new Map<string, GridPrincipal['privilegeTier']>(principals.map(p => [p.id.trim().toLowerCase(), p.privilegeTier])); const breaker = new HostTimeoutBreaker(host.hostTimeouts)
  let priorQuarantine: readonly V9PriorQuarantine[] = []
  try { priorQuarantine = host.priorQuarantine?.(run) ?? [] } catch { /* advisory */ }
  try { seedV9BreakerFromPriorQuarantine(breaker, priorQuarantine, approvedOrigins, (msg, detail) => host.storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail })) } catch { /* advisory */ }
  const edgeProtectedOrigins = v9EdgeProtectedOrigins(priorQuarantine, approvedOrigins)
  const personaLedger = new PersonaObjectLedger({ principals }), wireCatalog = adoptV9RunWorldState({ runId: run.id, storage: host.storage, approvedOrigins, secrets, personaLedger }), hostMintLedger = seedHostMintLedgerFromGrant(grant.personas) // pre-Phase-0 catalog, backfilled from stored Phase-0 exchanges
  hydratePersonaLedgerFromStorage(personaLedger, host.storage, run.id, secrets)
  const egress: V9EgressCtx = { host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta, nonProbeArms, principalTiers, deadlineMs, breaker, personaLedger, wireCatalog, hostMintLedger, credentialProvenance }
  const v9Transport = createV9BrokerTransport(egress), v9RaceTransport = createV9BrokerRaceTransport(egress), v9WebSocketTransport = createV9BrokerWebSocketTransport(egress)
  const specialistPool = resolveSpecialistModelPool(host.profiles)
  const baseTurnDriver = createV9TurnDriver({
    storage: host.storage, signal: host.signal, run, pool, reasoningPool: specialistPool.pool, secrets, metrics, deadlineMs, maxDurationMs,
    ...(host.turnTimeouts ? { turnTimeouts: host.turnTimeouts } : {}),
    checkRunLimit: () => checkRunLimit(host, run.id, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(host, run.id, metrics, deadlineMs),
  })
  const v9TurnDriver: Option7TurnDriver = req => { rounds.observe(v9Wave2RoundOf(req.messages)); return baseTurnDriver(req) }
  const coverage = createV9CoverageLedger(host, run, assignment.id)
  const v9RepoDir = resolveV9RepoDir(host.storage, run.projectId), hostRolePremises: IntraTenantRolePremise[] = [], runtimeServerActions = loadRuntimeServerActionsFromStorage(host.storage, run.id)
  let policyLeads: readonly MissingRoleGuardLead[] = [], diskSdlOperations: readonly GraphqlSdlOperation[] = []
  if (v9RepoDir && !host.signal.aborted) {
    const policyStage = degradeTo(attempt('v9.policy_model', () => extractPolicyModel({ repoRoot: v9RepoDir, ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}) })), null)
    if (policyStage.value) { policyLeads = policyStage.value.missingGuardLeads; hostRolePremises.push(...buildHostRolePremisesFromPolicy(policyStage.value.rolePremises)) }
    const sdlStage = degradeTo(attempt('v9.data_access_obligations', () => collectDataAccessObligations(v9RepoDir, { adapters: [], signal: host.signal }).sdlOperations), [])
    diskSdlOperations = sdlStage.value
    reportDegradedStages([policyStage, sdlStage], (message, detail) => host.storage.event(run.id, 'v9.advisory_stage.degraded', message, { assignmentId: assignment.id, ...detail }))
  }
  const sdlOperations = mergeGraphqlSdlOperations(diskSdlOperations, runtimeCatalogs.sdlOperations)
  const proveHypothesis = createLiveProveHypothesisHost({ runId: run.id, allowedOrigins: approvedOrigins, personaLedger, wireCatalog, personas: grant.personas ?? new Map(), armOnlyPrincipalIds: scopePolicy.armOnlyPrincipalIds ?? [], transport: v9Transport, getRecordedExchanges: () => recordedExchanges, hostRolePremises, kisSink: liveKisSink(host.storage, run.id), // C11 Proof Compiler (default-OFF: KOVO_PROVE_HYPOTHESIS_V1)
    persistFinding: input => { const id = persistConfirmedKernelFinding({ storage: host.storage, run, assignment, secrets, coverage, ...input }); metrics.confirmedPersisted += 1; return id }, onEvent: (kind, message, detail) => { try { host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail }) } catch { /* ignore if closed */ } } })
  const baseOracleHandlers = createV9LiveOracleHandlers({ host, run, assignment, grant, secrets, metrics, approvedOrigins, repoRoot: v9RepoDir, proveHypothesis, verifyBackend: makeLocalVerifyBackend(host.backend, host.storage.project(run.projectId).environment === 'local-lab'), hostMintLedger, hostRolePremises, credentialProvenance, confirmVeto: { turnDriver: baseTurnDriver } })
  const mintOracleHandlers = baseOracleHandlers.mintCanary ? { ...baseOracleHandlers, mintCanary: async (args: Parameters<NonNullable<typeof baseOracleHandlers.mintCanary>>[0]) => mintTenancyCanaryIntoLedger(args as Parameters<typeof mintTenancyCanaryIntoLedger>[0], grant.personas, hostMintLedger) ?? baseOracleHandlers.mintCanary!(args) } : baseOracleHandlers
  const rawVerifier = createV9KernelVerifier(host, run, assignment, grant, secrets, metrics, recordedExchanges, coverage, { hostMintLedger, hostRolePremises, credentialProvenance, nonProbeArms, choreography: createLiveChoreographySeam({ transport: v9Transport, recordedExchanges, routes, isRunStop: err => err instanceof BudgetExceededError || host.signal.aborted || metrics.terminationReason !== 'completed' }) })
  const onMatrixConfirmed = (outcome: MatrixTenancyCorroborationOutcome) => { const p = persistMatrixTenancyFinding({ storage: host.storage, run, assignment, outcome, secrets, coverage }); if (p.created) metrics.confirmedPersisted += 1; return p }
  const v9Verifier = Object.assign(serializeVerifierByOrigin(rawVerifier, {
    signal: host.signal,
    onQueued: ({ origins, waitedMs }) => { try { host.storage.event(run.id, 'v9.verify.origin_queued', `v9 verify_chain waited ${waitedMs}ms for an in-flight verify on ${origins.join(', ')}`, { assignmentId: assignment.id, origins: [...origins], waitedMs }) } catch { /* ignore if closed */ } },
  }), { onPreflightReject: rawVerifier.onPreflightReject, credentialProvenance }) // coordinator adopts this store for World Builder
  const v9OracleHandlers = mintOracleHandlers.submitVerifyScript ? { ...mintOracleHandlers, submitVerifyScript: withRecordedTranscriptAdjudication(mintOracleHandlers.submitVerifyScript, v9Verifier, recordedExchanges, grant.personas ?? new Map()) } : mintOracleHandlers // empty-transcript `claims_missing` -> HostTranscriptAdjudicator over brokered exchanges
  const v9CorroboratedVerifier = createV9CorroboratedVerifier({
    storage: host.storage, run, assignment, secrets, coverage, inScopeOrigins: approvedOrigins,
    recordedExchanges, exchangeMeta, repoDir: v9RepoDir, onConfirmed: () => { metrics.confirmedPersisted += 1 },
  })

  const onFact = (fact: Option7FactRecord): void => {
    try { host.storage.addFact(run, assignment, { kind: fact.kind, origin: fact.origin.startsWith('http://') || fact.origin.startsWith('https://') ? fact.origin : primaryOrigin, summary: fact.summary.slice(0, 320), ...(fact.data ? { data: fact.data } : {}), secrets }) } catch { /* ignore if closed */ }
  }
  const finalizeRun = (result: Option7RunResult | null, failedError?: string): void => {
    releaseV9RunWorldState(run.id, wireCatalog); try { disposeClones() } catch { /* ignore */ }; try { host.personaAuth.stopRunRefreshers(run.id) } catch { /* ignore */ }
    const turns = result?.turnsExecuted ?? 0, hasProgress = metrics.probesSent > 0 || metrics.tokens > 0 || turns > 0, softStop = metrics.terminationReason === 'budget_exhausted' || metrics.terminationReason === 'timed_out', markComplete = !failedError || softStop || hasProgress
    const outcome = !failedError ? `Option 7 v9 completed (${metrics.confirmedPersisted} confirmed finding(s), ${metrics.probesSent} probe(s), ${metrics.terminationReason}).` : markComplete ? `Option 7 v9 finished with partial progress (${metrics.confirmedPersisted} confirmed, ${metrics.probesSent} probe(s)): ${failedError.slice(0, 180)}` : failedError
    try {
      const existing = host.storage.worker(assignment.id), alreadyTerminal = existing !== undefined && (existing.status === 'complete' || existing.status === 'failed' || existing.status === 'canceled')
      if (!alreadyTerminal) host.storage.updateWorker(assignment.id, { status: markComplete ? 'complete' : 'failed', lease: null, leaseExpiresAt: null, ...(turns > 0 ? { turnsUsed: turns } : {}), outcome })
      else if (turns > 0) host.storage.updateWorker(assignment.id, { turnsUsed: turns })
    } catch { /* ignore */ }
    try { releaseLiveClaim?.() } catch { /* ignore */ }; try { recordV9OriginCoverage(host, run, assignment, breaker, secrets) } catch { /* ignore if closed */ }
    // Pure-v9 Report parity (written BEFORE the report): threat model, swept coverage cells, settled seeded steps, final round.
    let closing = false
    try { closing = host.storage.run(run.id).status === 'running' && !(markComplete && metrics.terminationReason === 'budget_exhausted') } catch { /* ignore */ }
    try { if (result) persistV9ThreatModel(host.storage, run, result.assets, approvedCandidateOrigins, new Set(result.confirmedFindings.map(f => f.terminal.origin.toLowerCase()))) } catch { /* advisory */ }
    try { coverage.closeSweep(approvedCandidateOrigins, recordedExchanges, { completed: !failedError && metrics.terminationReason === 'completed', terminationReason: failedError ? 'failed' : metrics.terminationReason }) } catch { /* advisory */ }
    try { if (closing) settleV9SeededSteps(host.storage, run, assignment.id, result?.assets ?? null) } catch { /* advisory */ }
    rounds.observe(result?.wave2?.rounds ?? 0)
    try {
      host.storage.transaction(() => {
        const fresh = host.storage.run(run.id); if (fresh.status !== 'running') return
        if (!markComplete) { host.storage.setStatus(fresh, 'failed'); host.storage.writeReport(host.storage.run(run.id), true); return }
        if (metrics.terminationReason === 'budget_exhausted') { host.storage.setStatus(fresh, 'budget_paused'); host.storage.writeReport(host.storage.run(run.id), true); return }
        host.storage.updateRun(run.id, { phase: 'complete' }); host.storage.setStatus(host.storage.run(run.id), 'complete'); host.storage.writeReport(host.storage.run(run.id), Boolean(failedError) || metrics.terminationReason !== 'completed')
      })
    } catch { /* ignore if closed */ }
  }
  return {
    storage: host.storage, v9TurnDriver, v9Transport, v9RaceTransport, ...(v9WebSocketTransport ? { v9WebSocketTransport } : {}), v9Verifier, v9CorroboratedVerifier, v9OracleHandlers, v9RepoDir, routes, allowedOrigins: approvedOrigins,
    hasReasoningPool: specialistPool.hasDedicatedReasoning, personaLedger, wireCatalog, onMatrixConfirmed,
    ...(policyLeads.length > 0 ? { policyLeads } : {}), ...(sdlOperations.length > 0 ? { sdlOperations } : {}), ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
    v9SetPrecomputedScaResults: v9CorroboratedVerifier.setPrecomputedScaResults,
    maxTurnsPerBranch: computeV9MaxTurnsPerBranch(run), principals, principalScopePolicy: scopePolicy, signal: host.signal,
    ...buildV9LiveRepoBashAndBrowserSeam({ backend: host.backend, repoDir: v9RepoDir, runId: run.id, signal: host.signal, scope: liveRunScope(run.id, host.signal), allowedOrigins: approvedOrigins, ...(host.browserDiscovery !== undefined ? { browserDiscovery: host.browserDiscovery } : {}), edgeProtectedOrigins,
      hostBreaker: { breaker, hooks: hostBreakerHooks(egress) }, onError: message => { try { host.storage.event(run.id, 'v9.repo_bash.error', message, { assignmentId: assignment.id }) } catch { /* ignore if closed */ } } }),
    deadlineMs, ...(edgeProtectedOrigins.length > 0 ? { edgeProtectedOrigins } : {}),
    shouldStop: () => checkRunLimit(host, run.id, metrics, deadlineMs), onFact, onEvent: (kind, message, detail) => { try { host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail }) } catch { /* ignore if closed */ } }, getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - startedAt }),
    transcript: { directory: host.storage.directory, sessionId: assignment.sessionId, secrets },
    onTurn: record => { try { host.storage.updateWorker(assignment.id, { turnsUsed: record.turnsExecuted }) } catch { /* ignore if closed */ } },
    onComplete: result => finalizeRun(result), onError: err => finalizeRun(null, err instanceof Error ? err.message : String(err)),
  }
}
