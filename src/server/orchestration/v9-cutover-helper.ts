/**
 * Kill-v8 Stage 1 cutover: pure Option 7 v9 is the single authoritative live LLM engine.
 *
 * Kill-v8 Stage 2 deleted the legacy v8 engine and its rollback switch: every live (non-`--no-llm`) run
 * is v9-owned, a server-restart resume of an `investigation`-phase run re-enters v9 (Phase-0 is skipped
 * via `phase0CompletedAt`), and a v9 run that cannot start fails loudly (there is no other engine).
 * The host side of v9 Report parity (OWASP coverage cells) lives here so `v9` never imports
 * `orchestration`.
 */
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import type { PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import { getOrCreatePrincipalCustodyStore, mergeRunSecretsWithCustody } from '../boundary/custody/principal.ts'
import { personaSecrets, resolveRunPersonas, type ResolvedPersona } from '../boundary/custody/vault.ts'
import type { BrokerExchangeResult, Grant } from '../boundary/transport/broker.ts'
import { categoryToOwaspCoverageCategory } from '../coverage-category.ts'
import { collectDataAccessObligations, type DataAccessObligation, type GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { extractPolicyModel, type MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { attempt, degradeTo, reportDegradedStages } from '../core/result/stage-result.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { NamedSecret } from '../redact.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { Run, Store } from '../store.ts'
import { persistMatrixTenancyFinding } from '../verify/inline/matrix-tenancy-corroborator.ts'
import { stripNamedSecrets } from '../engine/corroborated-verify-helpers.ts'
import { HostTimeoutBreaker, sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import {
  buildV9LiveSeam, confirmMatrixSweepAnomalies, enrichMatrixSweepRoutes, executeMatrixSweep,
  formatMatrixSweepSummary, maybeRunV9Option7Engine,
  type MatrixSweepConfirmResult, type MatrixSweepResult, type MatrixSweepTransport, type V9CoverageRecorder, type V9LiveSeamHost,
} from '../engine/index.ts'
import { confirmPreSweepSecondaryFkObligations, seedAuthenticatedBaselines } from '../engine/matrix-sweep-confirm.ts'
import { bootstrapV9Routes, buildV9Grant, computeV9DeadlineMs, resolveV9RepoDir, toBrokerRequest } from '../engine/live-adapters.ts'
import { createV9CoverageLedger, markV9InvestigationPhase, recordV9OriginCoverage, seedV9BreakerFromPriorQuarantine, settleV9SeededSteps, v9PersonaOriginScope, type V9PriorQuarantine } from '../engine/live-seam-helpers.ts'
import { hydratePersonaLedgerFromStorage, PersonaObjectLedger } from '../engine/persona-object-ledger.ts'
import { loadRuntimeServerActionsFromStorage, type RuntimeServerAction } from '../engine/probing-helpers.ts'
import type { GridPersonaPrincipal, GridPrincipal } from '../engine/proxy-grid.ts'
import { adoptV9RunWorldState, releaseV9RunWorldState } from '../engine/run-world-state.ts'
import { diffOrmQueryScoping } from '../engine/sibling-guard-diff.ts'
import { policyLeadsEnabled } from '../engine/whitebox-deterministic-promotion.ts'
import type { WireTemplateCatalog } from '../engine/wire-template-catalog.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'
import { scaleRunWorkerConcurrency, type ScaleRunWorkerConcurrencyInput } from './startup-parallel.ts'

export { assertV9ModelConfigured } from '../engine/index.ts'

export interface MatrixNoLlmRunSummary {
  readonly sweep: MatrixSweepResult; readonly confirm: MatrixSweepConfirmResult; readonly probesSent: number; readonly confirmedPersisted: number
}

const NOLLM_ORM_ADAPTERS = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
const NOLLM_MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** Host coverage sink for v9: taxonomy category -> OWASP cell, scope-gated, written through the authoritative `upsertCoverageEntry`. */
export function createV9CoverageRecorder(storage: Store, permitted: (run: Run, origin: string) => boolean): V9CoverageRecorder {
  return (run, assignmentId, entry) => {
    const category = categoryToOwaspCoverageCategory(entry.category)
    if (!category) return
    const fresh = storage.run(run.id), key = entry.origin.toLowerCase()
    // Report rows join on the exact approved candidate origin, so canonicalize the engine's (lower-cased) origin.
    const origin = fresh.candidates.find(c => fresh.approved.includes(c.id) && c.origin.toLowerCase() === key)?.origin ?? entry.origin
    if (!permitted(fresh, origin)) return
    storage.upsertCoverageEntry(fresh, assignmentId, {
      origin, category, status: entry.status, summary: entry.summary,
      ...(entry.linkedFindingId ? { linkedFindingId: entry.linkedFindingId } : {}),
      ...(entry.proofGapReason ? { proofGapReason: entry.proofGapReason } : {}),
      ...(entry.route ? { route: entry.route } : {}),
      ...(entry.exchangeIds?.length ? { exchangeIds: entry.exchangeIds } : {}),
    })
  }
}

/**
 * v9 Crown-Jewel Asset Owner pool width, with the same precedence as the former v8 Phase-B AIMD ceiling: explicit
 * `workerConcurrencyOverride` > `KOVO_PHASE_B_CONCURRENCY`/`KOVO_WORKER_CONCURRENCY` > a non-default (workload-scaled or
 * operator-chosen, >= 2) `run.workerConcurrency`. `undefined` keeps the engine's own default (the legacy single-slot `1`
 * starvation guard and default runs are unchanged); the engine clamps whatever it receives to its own hard cap.
 */
export function resolveV9AssetConcurrency(run: Pick<Run, 'workerConcurrency'>, explicitOverride?: number, env: NodeJS.ProcessEnv = process.env): number | undefined {
  if (explicitOverride !== undefined) return Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(explicitOverride)))
  const fromEnv = parseEnvPhaseBConcurrencyOverride(env)
  if (fromEnv !== undefined) return fromEnv
  return run.workerConcurrency >= 2 && run.workerConcurrency !== defaultWorkerConcurrency ? Math.min(maxWorkerConcurrency, Math.floor(run.workerConcurrency)) : undefined
}

/**
 * Run the live v9 engine for one (Phase-0-prepared) run; a seam that does not start is a hard failure, never a v8 fallback.
 * `concurrency` routes the v9 run through the authoritative `scaleRunWorkerConcurrency` primitive (persisted
 * `run.workerConcurrency` + one `run.worker_concurrency_scaled` event per scope revision) and sizes the v9 asset pool from it.
 */
export async function runV9Cutover(host: V9LiveSeamHost, preparedRun: Run, concurrency?: ScaleRunWorkerConcurrencyInput): Promise<void> {
  const run = concurrency ? scaleRunWorkerConcurrency(host.storage, preparedRun, concurrency) : preparedRun
  const seamHost: V9LiveSeamHost = host.recordCoverage ? host : { ...host, recordCoverage: createV9CoverageRecorder(host.storage, host.permitted) }
  const assetConcurrency = resolveV9AssetConcurrency(run, concurrency?.explicitOverride, concurrency?.env)
  const seam = buildV9LiveSeam(seamHost, run)
  const started = maybeRunV9Option7Engine(assetConcurrency !== undefined ? { ...seam, assetConcurrency } : seam, run)
  if (started === null) throw new Error('Option 7 v9 engine did not start for a live run (no v9 turn driver/transport/verifier).')
  await started
}

function bootstrapNoLlmPersonas(host: V9LiveSeamHost, run: Run, assignmentId: string): {
  personas: Map<string, ResolvedPersona>; principals: GridPrincipal[]; secrets: NamedSecret[]; disposeClones: () => void
} {
  const resolved = resolveRunPersonas(host.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: host.storage.directory })
  custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>()
  for (const [handle, basePersona] of resolved.entries()) {
    let unscopedFallback = false
    const cloned = cloneWorkerPersona(
      basePersona, assignmentId,
      (h, wid) => {
        const runSession = host.personaAuth.cloneSession(h, wid, run.id)
        if (runSession) return runSession
        const shared = host.personaAuth.cloneSession(h, wid)
        if (shared && !shared.runId) { unscopedFallback = true; return shared }
        shared?.dispose()
        return null
      },
      h => host.personaAuth.sessions.session(h, run.id) ?? (unscopedFallback ? host.personaAuth.sessions.session(h) : null),
      run.id,
    )
    if (cloned) { clones.push(cloned.clone); personas.set(handle, cloned.persona) }
    else personas.set(handle, basePersona)
  }
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, privilege: p.privilege, tenantRef: p.tenantRef })
    const privTier: GridPrincipal['privilegeTier'] = /^(?:anon|anonymous)$/i.test(p.handle) ? 'anon' : (p.privilege === 'admin' || p.privilege === 'owner' || cls.elevated ? 'high' : 'low')
    return { id: p.handle, tenantId: p.tenantRef?.trim() || cls.tenants[0] || 'unresolved', role: p.privilege || p.roleLabel?.trim() || 'member', privilegeTier: privTier, authState: cls.revokedStale ? 'revoked' : 'active', multiTenant: cls.multiTenant, ...v9PersonaOriginScope(p) }
  })
  const principals: GridPrincipal[] = authPrincipals.some(p => /^(?:anon|anonymous)$/i.test(p.id)) ? authPrincipals : [{ id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }, ...authPrincipals]
  return { personas, principals, secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody), disposeClones: () => { for (const c of clones) c.dispose() } }
}

function closeMatrixNoLlmRun(host: V9LiveSeamHost, run: Run, assignmentId: string, wireCatalog: WireTemplateCatalog, breaker: HostTimeoutBreaker, secrets: readonly NamedSecret[], disposeClones: () => void, releaseLiveClaim: (() => void) | null, confirmedPersisted: number, probesSent: number): void {
  releaseV9RunWorldState(run.id, wireCatalog)
  try { disposeClones() } catch { /* ignore */ }
  try { host.personaAuth.stopRunRefreshers(run.id) } catch { /* ignore */ }
  try { host.storage.updateWorker(assignmentId, { status: 'complete', lease: null, leaseExpiresAt: null, outcome: `V10 matrix sweep (--no-llm) completed: ${confirmedPersisted} confirmed finding(s), ${probesSent} probe(s).` }) } catch { /* ignore */ }
  try { releaseLiveClaim?.() } catch { /* ignore */ }
  try { const worker = host.storage.worker(assignmentId); if (worker) recordV9OriginCoverage(host, run, worker, breaker, secrets) } catch { /* ignore */ }
  try { settleV9SeededSteps(host.storage, run, assignmentId, null) } catch { /* ignore */ }
  try { host.storage.transaction(() => { const fresh = host.storage.run(run.id); if (fresh.status !== 'running') return; host.storage.updateRun(run.id, { phase: 'complete' }); host.storage.setStatus(host.storage.run(run.id), 'complete'); host.storage.writeReport(host.storage.run(run.id), false) }) } catch { /* ignore */ }
}

/**
 * Full `$0`-LLM runner for `--no-llm` (`deterministicOnly`; zero LLM profiles required). The Recall v10 matrix sweep is
 * the sole `--no-llm` path (the legacy deterministic floor lane is retired), so `KOVO_V10_MATRIX_SWEEP` does not gate it;
 * that flag only controls the agentic Option-7 matrix sweep.
 */
export async function runV10MatrixSweepNoLlm(host: V9LiveSeamHost, run: Run, env: Readonly<Record<string, string | undefined>> = process.env): Promise<MatrixNoLlmRunSummary> {
  const startedAt = Date.now(), deadlineMs = computeV9DeadlineMs(startedAt, host.maxDurationMs)
  markV9InvestigationPhase(host, run)
  const approvedOrigins = [...new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin.toLowerCase()))]
  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0], primaryOrigin = approvedOrigins[0]
  const assignment = host.storage.makeWorker(run, 'investigation', primaryAsset, 'V10 Matrix Sweep (--no-llm)', 'Execute $0-LLM deterministic multi-persona matrix sweep and host confirmation-kernel verification.')
  let releaseLiveClaim: (() => void) | null = null
  try { releaseLiveClaim = host.claimLiveAssignment?.(assignment) ?? null; if (releaseLiveClaim) host.storage.updateWorker(assignment.id, { status: 'running' }) } catch { /* ignore */ }
  const { personas, principals, secrets, disposeClones } = bootstrapNoLlmPersonas(host, run, assignment.id)
  const grant: Grant = buildV9Grant(host, run, assignment.id, personas, secrets), breaker = new HostTimeoutBreaker(host.hostTimeouts)
  try { const prior: readonly V9PriorQuarantine[] = host.priorQuarantine?.(run) ?? []; seedV9BreakerFromPriorQuarantine(breaker, prior, approvedOrigins, (msg, detail) => host.storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail })) } catch { /* advisory */ }
  const personaLedger = new PersonaObjectLedger({ principals }), wireCatalog = adoptV9RunWorldState({ runId: run.id, storage: host.storage, approvedOrigins, secrets, personaLedger })
  hydratePersonaLedgerFromStorage(personaLedger, host.storage, run.id, secrets)
  const coverage = createV9CoverageLedger(host, run, assignment.id), repoDir = resolveV9RepoDir(host.storage, run.projectId)
  const runtimeServerActions: RuntimeServerAction[] = loadRuntimeServerActionsFromStorage(host.storage, run.id)
  let probesSent = 0, confirmedPersisted = 0
  const shouldStop = (): string | null => (host.signal.aborted ? 'aborted' : Date.now() >= deadlineMs ? 'timed_out' : null)
  const brokerTransport: MatrixSweepTransport = async req => {
    const { brokerReq } = toBrokerRequest({ run, assignmentId: assignment.id, grant, secrets }, req, () => undefined, breaker.requestTimeoutMs)
    const res: BrokerExchangeResult = await sendThroughHostBreaker(breaker, req.origin, { aborted: () => host.signal.aborted, emitQuarantined: (msg, detail) => { try { host.storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail }) } catch { /* ignore */ } } }, () => host.broker.executeHttp(brokerReq, grant, host.signal))
    probesSent += 1
    const saved = host.storage.recordExchange({ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: res.origin, finalOrigin: res.finalOrigin, redirectOrigins: res.redirectOrigins, method: res.method, pathAndQuery: res.pathAndQuery, personaHandle: res.personaHandle ?? req.principalId ?? null, status: res.status, mediaType: res.mediaType, reqHeaders: res.reqHeaders, respHeaders: res.respHeaders, body: res.body, durationMs: res.durationMs, secrets })
    host.storage.noteEndpointProbe({ runId: run.id, scopeRevision: run.scopeRevision, origin: res.origin, method: res.method, pathAndQuery: res.pathAndQuery, testedClass: 'v10_matrix_sweep', source: 'surface_probe', status: res.status })
    const finalPath = res.finalPathAndQuery ?? res.pathAndQuery
    const finalUrl = res.finalOrigin && finalPath ? `${res.finalOrigin}${finalPath}` : undefined
    return { status: res.status, exchangeId: saved.id, headers: res.respHeaders, bodyText: stripNamedSecrets(res.body, secrets), durationMs: res.durationMs, ...(finalUrl ? { finalUrl } : {}), ...(res.redirectPaths?.length ? { redirectPaths: res.redirectPaths } : {}), stateMutated: NOLLM_MUTATION_METHODS.has(res.method.toUpperCase()) && res.status >= 200 && res.status < 300 }
  }
  let sweep: MatrixSweepResult = { sweepId: 'v10-matrix-sweep:empty', slotsPlanned: 0, slotsExecuted: 0, anomaliesFound: 0, leadsProduced: [], anomalies: [], confirmedCount: 0, elapsedMs: 0, aborted: false }
  let confirm: MatrixSweepConfirmResult = { confirmed: [], findingIds: [], remainingLeads: [], attempted: 0, rejected: 0, rejectedReasons: [], elapsedMs: 0 }
  try {
    let obligations: readonly DataAccessObligation[] = [], sdlOperations: readonly GraphqlSdlOperation[] = [], policyLeads: readonly MissingRoleGuardLead[] = []
    if (repoDir && !host.signal.aborted) {
      const obligationStage = degradeTo(attempt('v10.data_access_obligations', () => collectDataAccessObligations(repoDir, { adapters: NOLLM_ORM_ADAPTERS, scopingDiff: diffOrmQueryScoping, env, signal: host.signal })), null)
      if (obligationStage.value) { obligations = obligationStage.value.obligations; sdlOperations = obligationStage.value.sdlOperations }
      const policyStage = policyLeadsEnabled(env) ? degradeTo(attempt('v10.policy_model', () => extractPolicyModel({ repoRoot: repoDir, env, ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}) }).missingGuardLeads), []) : null
      if (policyStage) policyLeads = policyStage.value
      reportDegradedStages(policyStage ? [obligationStage, policyStage] : [obligationStage], (message, detail) => host.storage.event(run.id, 'v10.advisory_stage.degraded', message, { assignmentId: assignment.id, ...detail }))
    }
    const routes = enrichMatrixSweepRoutes({ baseRoutes: bootstrapV9Routes(host.storage, run), primaryOrigin, repoDir, obligations, policyLeads, sdlOperations })
    if (primaryOrigin && approvedOrigins.length > 0 && !host.signal.aborted) {
      const seedRes = await seedAuthenticatedBaselines({ transport: brokerTransport, routes, principals, allowedOrigins: approvedOrigins, wireCatalog, personaLedger, sdlOperations, hostBreaker: breaker, signal: host.signal, shouldStop })
      const onConfirmed = (outcome: Parameters<typeof persistMatrixTenancyFinding>[0]['outcome']) => { const p = persistMatrixTenancyFinding({ storage: host.storage, run, assignment, outcome, secrets, coverage }); if (p.created) confirmedPersisted += 1; return p }
      const onEvent = (kind: string, message: string, detail: Record<string, unknown>) => { try { host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail }) } catch { /* ignore */ } }
      const preConf = await confirmPreSweepSecondaryFkObligations({ transport: brokerTransport, principals, allowedOrigins: approvedOrigins, routes, wireCatalog, personaLedger, obligations, repoDir, hostBreaker: breaker, signal: host.signal, shouldStop, onConfirmed, onEvent })
      sweep = await executeMatrixSweep({ enabled: true, allowedOrigins: approvedOrigins, routes, principals, transport: brokerTransport, wireCatalog, personaLedger, obligations, policyLeads, sdlOperations, ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}), repoDir, hostBreaker: breaker, signal: host.signal, shouldStop, env })
      confirm = await confirmMatrixSweepAnomalies({
        anomalies: sweep.anomalies ?? [], leadsProduced: sweep.leadsProduced, transport: brokerTransport, principals, allowedOrigins: approvedOrigins, routes, wireCatalog, personaLedger, obligations, policyLeads, sdlOperations, runtimeServerActions, repoDir, hostBreaker: breaker, signal: host.signal, shouldStop,
        onConfirmed, onEvent, ...(preConf.confirmedOpKeys.size > 0 ? { preConfirmedOpKeys: preConf.confirmedOpKeys } : {}),
      })
      const totalConfirmed = preConf.confirmed.length + confirm.confirmed.length
      const seededObjectsCount = personaLedger.list().length || seedRes.succeeded
      const enrichedRoutesCount = routes.length
      sweep = { ...sweep, confirmedCount: totalConfirmed, seededObjectsCount, enrichedRoutesCount }
      const tel = formatMatrixSweepSummary(sweep, primaryOrigin)
      try { host.storage.addFact(run, assignment, { kind: tel.fact.kind, origin: tel.fact.origin, summary: tel.fact.summary.slice(0, 320), data: tel.fact.data, secrets }) } catch { /* ignore */ }
      try { host.storage.event(run.id, 'v10.matrix_sweep.completed', tel.note, { mode: 'no_llm', sweepId: sweep.sweepId, slotsPlanned: sweep.slotsPlanned, slotsExecuted: sweep.slotsExecuted, anomaliesFound: sweep.anomaliesFound, confirmAttempted: preConf.attempted + confirm.attempted, confirmRejected: preConf.rejected + confirm.rejected, confirmedPersisted, seededObjectsCount, enrichedRoutesCount, probesSent, obligationsCount: obligations.length, policyLeadsCount: policyLeads.length, elapsedMs: Date.now() - startedAt }) } catch { /* ignore */ }
    }
  } finally { closeMatrixNoLlmRun(host, run, assignment.id, wireCatalog, breaker, secrets, disposeClones, releaseLiveClaim, confirmedPersisted, probesSent) }
  return { sweep, confirm, probesSent, confirmedPersisted }
}

/**
 * Run the `$0`-LLM deterministic V10 matrix sweep + host confirmation kernel for every `--no-llm`
 * (`deterministicOnly`) run (the sole `--no-llm` path; never requires an LLM profile).
 */
export async function runV10MatrixNoLlmCutover(host: V9LiveSeamHost, preparedRun: Run, _concurrency?: ScaleRunWorkerConcurrencyInput): Promise<void> {
  const seamHost: V9LiveSeamHost = host.recordCoverage ? host : { ...host, recordCoverage: createV9CoverageRecorder(host.storage, host.permitted) }
  await runV10MatrixSweepNoLlm(seamHost, preparedRun)
}

/**
 * After a v9 task ends un-aborted, the run must have left `running` (finalize closes it). If it did not, close it
 * explicitly as `failed` so the tick loop never re-enters v9 for a run whose engine already finished.
 */
export function closeUnsettledV9Run(storage: Store, runId: string, aborted: boolean): void {
  if (aborted) return
  try {
    storage.transaction(() => {
      const current = storage.run(runId)
      if (current.status !== 'running' || current.phase !== 'investigation') return
      storage.event(runId, 'v9.option7.unsettled', 'Option 7 v9 engine ended without closing the run; failing it instead of re-entering the engine.', { phase: current.phase })
      storage.setStatus(current, 'failed')
      storage.writeReport(storage.run(runId), true)
    })
  } catch { /* store closed */ }
}
