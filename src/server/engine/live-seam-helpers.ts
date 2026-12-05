/**
 * V9 live-seam helpers (split out of `live-adapters.ts` to keep it under the layer file cap):
 * the broker `Grant` for a v9 run (scope/tier/approval callbacks + lossless denial audit meta),
 * the public Tier-3 state-change policy, planner dead-host inheritance for the per-host breaker,
 * finalize-time per-origin coverage facts, and pure-v9 Report/UI parity (OWASP coverage cells via a
 * host callback, seeded chain-step settlement, threat-model entries, Wave-2 round telemetry).
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { authorizeStateChange, type StateChangeApprovalContext } from '../boundary/transport/approval-judge.ts'
import type { BrokerAuditMeta, Grant } from '../boundary/transport/broker.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { CrownJewelAsset } from './asset-triage.ts'
import { findDeterministicHeaderViolation, normalizeOriginAllowlist, personaAllowsOrigin, V9BrokerPolicyRejection } from './broker-policy.ts'
import { hostCoverageOutcome, normalizeBreakerOrigin, type HostTimeoutBreaker } from './host-timeout-breaker.ts'
import type { LiveRunGraph } from './live-adapters.ts'
import { isLocalLabAllowed } from '../core/config/index.ts'

/** Stable, actionable denial code for an unapproved public-target state change (kept in audit meta + events). */
export const V9_STATE_CHANGE_DENIAL_CODE = 'state_change_requires_approval'

/** Preserve EVERY string field of broker audit meta (re-redacted, bounded) so denial context is never dropped. */
function auditMetaDetail(meta: BrokerAuditMeta | undefined, secrets: readonly NamedSecret[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(meta ?? {})) {
    const c = typeof v === 'string' ? redact(v, secrets).replace(/[\r\n\0]+/g, ' ').trim() : ''; if (c) out[k] = c.length > 512 ? `${c.slice(0, 512)}…` : c }
  if (out.reason && !out.code && /approval required/i.test(out.reason)) out.code = V9_STATE_CHANGE_DENIAL_CODE
  return out
}

/** Public Tier-3 state change: active operator lease (shared `authorizeStateChange`, as v8), else Tier-3 `yolo` (never `prod_readonly`
 * or race/RCE/compressed/method-override shapes). Denials emit an explicit `state_change_requires_approval` event; never silent. */
function authorizePublicStateChange(host: LiveRunGraph, f: Run, assignmentId: string, secrets: readonly NamedSecret[], denied: Set<string>,
  origin: string, method: string, pathAndQuery: string, c?: StateChangeApprovalContext): boolean {
  if (authorizeStateChange({ runId: f.id, origin, method, pathAndQuery, scopeRevision: f.scopeRevision, context: c ?? null, leaseAuthorizes: host.storage.approvalLeaseAuthorizer(f.id) }).approved) return true
  const preview = redact(`${method.toUpperCase()} ${origin}${pathAndQuery}`, secrets).slice(0, 400), readOnlyEnv = f.environmentMode === 'prod_readonly'
  const hardEscalation = !c || Boolean(c.isRaceBurst || c.isRceProof || c.hasCompressedBody || c.hasMethodOverride), worker = host.storage.worker(assignmentId)
  if (f.capabilityTier >= 3 && f.approvalPolicy === 'yolo' && !readOnlyEnv && !hardEscalation && worker) {
    host.storage.recordAutoApprovalDecision(f, worker, { origin, method, pathAndQuery, personaHandle: c?.personaHandle ?? null, rationale: 'v9 Option 7 autonomous Tier-3 state change',
      requestPreview: preview, decision: 'approved', decidedBy: 'auto-yolo', riskLevel: 'medium', policyNote: 'Autonomous (yolo) policy on an approved in-scope origin; broker hard invariants enforced.', secrets })
    return true
  }
  const detail = readOnlyEnv ? 'prod_readonly environment never permits state changes' : f.capabilityTier < 3 ? 'run capability tier is below 3' : f.approvalPolicy === 'strict' ? 'strict approval policy'
    : f.approvalPolicy === 'yolo' ? 'request shape always requires explicit human approval' : 'no active approval lease for this route'
  const key = `${origin} ${method.toUpperCase()} ${pathAndQuery} ${detail}`
  if (!denied.has(key) && denied.size < 200 && denied.add(key)) host.storage.event(f.id, 'v9.state_change_denied', `v9 state change denied (${V9_STATE_CHANGE_DENIAL_CODE}): ${preview}`, { assignmentId, origin, method: method.toUpperCase(),
    path: redact(pathAndQuery, secrets).slice(0, 512), reason: V9_STATE_CHANGE_DENIAL_CODE, code: V9_STATE_CHANGE_DENIAL_CODE, detail })
  return false
}

export function buildV9Grant(
  host: LiveRunGraph, run: Run, assignmentId: string, personas: Map<string, ResolvedPersona>, secrets: NamedSecret[],
): Grant {
  const project = host.storage.project(run.projectId)
  const allowLocalLab = project.environment === 'local-lab'
  const permittedAtAdmission = new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin))
  const readMaxRps = (): number => { try { return host.storage.run(run.id)?.maxRpsPerOrigin ?? run.maxRpsPerOrigin } catch { return run.maxRpsPerOrigin } }
  const deniedStateChanges = new Set<string>()
  return {
    tier: run.capabilityTier, tenantId: project.tenantId,
    get maxRpsPerOrigin() { return readMaxRps() }, getMaxRpsPerOrigin: readMaxRps,
    allowLocalLab, personas, secrets,
    ...(project.sandboxWriteAllowlist?.length ? { sandboxWriteAllowlist: project.sandboxWriteAllowlist } : {}),
    storage: host.storage, canaryBroker: host.canaryBroker, scopeRevision: run.scopeRevision,
    scopePolicy: host.storage.scopePolicy(run), approvalPolicy: run.approvalPolicy,
    approvalLeases: (o, m, p, ph) => allowLocalLab ? false : host.storage.approvalLeaseAuthorizer(run.id)(o, m, p, ph),
    mintCanary: (purpose, origin) => { const m = host.canaryBroker.mintCanary(run.id, purpose, origin, { storage: host.storage, assignmentId }); return { httpUrl: m.httpUrl, url: m.url } },
    canRead: origin => {
      if (host.signal.aborted) return false
      try { const f = host.storage.run(run.id); return f.status === 'running' && permittedAtAdmission.has(origin) && host.permitted(f, origin) } catch { return false }
    },
    isStateChangeApproved: (origin, method, pathAndQuery, context) => {
      if (host.signal.aborted) return false
      try {
        const f = host.storage.run(run.id)
        if (f.status !== 'running' || !permittedAtAdmission.has(origin) || !host.permitted(f, origin)) return false
        if (allowLocalLab) return isLocalLabAllowed() && f.capabilityTier >= 3 && (f.approvalPolicy ?? 'auto_review') !== 'strict'
        return authorizePublicStateChange(host, f, assignmentId, secrets, deniedStateChanges, origin, method, pathAndQuery, context)
      } catch { return false }
    },
    audit: (action, target, status, meta) => {
      const d = auditMetaDetail(meta, secrets), what = [d.method, d.path, 'on'].filter(Boolean).join(' ')
      const message = `v9 broker ${action}: ${what === 'on' ? '' : `${what} `}${target.slice(0, 180)}${d.reason ? ` (${d.reason.slice(0, 180)})` : ''}`
      try { host.storage.event(run.id, `broker.${action}`, message, { assignmentId, origin: target, ...(status !== undefined ? { status } : {}), ...d }) } catch { /* ignore if closed */ }
    },
  }
}

/** Workflow card title for one per-origin sweep assignment: `Option 7 v9 · <hostname>` (generic title only when unparseable). */
export function v9OriginSweepTitle(origin: string): string {
  try { const host = new URL(origin.trim()).hostname; if (host) return `Option 7 v9 · ${host}` } catch { /* unparseable origin -> generic title */ }
  return 'Option 7 v9 Origin Sweep'
}

const PRE_INVESTIGATION_PHASES: ReadonlySet<string> = new Set(['discovery', 'review', 'threat_model'])

/** v9 starts executing: advance a running run's phase to `investigation` (as v8 does) so the Workflow top bar shows 3/5, never regressing. */
export function markV9InvestigationPhase(host: Pick<LiveRunGraph, 'storage'>, run: Run): void {
  try {
    const fresh = host.storage.run(run.id)
    if (fresh.status === 'running' && PRE_INVESTIGATION_PHASES.has(fresh.phase)) host.storage.updateRun(run.id, { phase: 'investigation' })
  } catch { /* store closed / run gone: the phase is cosmetic and finalize still closes the run */ }
}

/** Grid-principal origin scope straight from the resolved persona (the same list the broker enforces). */
export const v9PersonaOriginScope = (p: Pick<ResolvedPersona, 'originAllowlist'>): { originAllowlist: string[] } => ({ originAllowlist: normalizeOriginAllowlist(p.originAllowlist) ?? [] })

/**
 * Pre-broker admission for requests the broker is GUARANTEED to deny: a persona sent outside its `originAllowlist`, or a
 * caller-set broker-owned header (Cookie, Host, Proxy-Authorization, ...; Authorization is left to the broker because
 * in-run observed/self-minted bearers may be admitted). Throws `V9BrokerPolicyRejection` with zero wire bytes and zero
 * `broker.denied` audit noise; the broker remains the authority for everything else.
 */
export function assertV9BrokerAdmissible(personas: ReadonlyMap<string, Pick<ResolvedPersona, 'originAllowlist'>> | undefined, origin: string,
  personaHandle: string | undefined, headers: Readonly<Record<string, string>>): void {
  const persona = personaHandle !== undefined ? personas?.get(personaHandle) : undefined
  if (persona && !personaAllowsOrigin(persona.originAllowlist, origin)) {
    throw new V9BrokerPolicyRejection({ reason: 'origin_not_in_persona_allowlist', origin, ...(personaHandle !== undefined ? { principalId: personaHandle } : {}), originAllowlist: normalizeOriginAllowlist(persona.originAllowlist) ?? [] })
  }
  const violation = findDeterministicHeaderViolation(headers, personaHandle !== undefined ? { personaHandle } : {})
  if (violation) throw new V9BrokerPolicyRejection({ reason: violation.reason, origin, header: violation.header, ...(personaHandle !== undefined ? { principalId: personaHandle } : {}) })
}

/** Per-origin coverage at finalize: fact per probed/quarantined approved origin + closed per-asset investigation (`failed` if quarantined). */
export function recordV9OriginCoverage(
  host: LiveRunGraph, run: Run, primary: Assignment, breaker: HostTimeoutBreaker, secrets: readonly NamedSecret[],
): void {
  const stats = new Map(breaker.originStats().map(st => [st.origin, st]))
  for (const asset of run.candidates.filter(c => run.approved.includes(c.id))) {
    const st = stats.get(normalizeBreakerOrigin(asset.origin)), outcome = st ? hostCoverageOutcome(st) : ''
    if (!st || (st.responses === 0 && !st.quarantined)) continue
    const worker = asset.id === primary.assetId ? primary : host.storage.makeWorker(run, 'investigation', asset, v9OriginSweepTitle(asset.origin), `v9 Option 7 sweep coverage for ${asset.origin}.`)
    if (worker !== primary) host.storage.updateWorker(worker.id, { status: st.quarantined ? 'failed' : 'complete', lease: null, leaseExpiresAt: null, outcome })
    host.storage.addFact(run, worker, { kind: 'note', origin: asset.origin, summary: `v9 origin coverage: ${outcome}`,
      data: { v9OriginStatus: st.quarantined ? 'quarantined' : 'probed', responses: st.responses, timeouts: st.timeouts }, secrets })
  }
}

/** One planner quarantine verdict (structural subset of the planner's `QuarantinedOriginRecord`). */
export interface V9PriorQuarantine { readonly origin: string; readonly source: string; readonly detail: string; readonly reason?: string }

/** C11-A: approved origins the planner quarantined as `edge_protected` (Phase-0 / telemetry HTTP 401 deployment-protection walls). */
export function v9EdgeProtectedOrigins(prior: readonly V9PriorQuarantine[], approvedOrigins: readonly string[]): string[] {
  const approved = new Set(approvedOrigins.map(normalizeBreakerOrigin))
  return [...new Set(prior.filter(q => q.reason === 'edge_protected').map(q => normalizeBreakerOrigin(q.origin)).filter(o => approved.has(o)))].sort()
}

const TIMEOUT_DETAIL_RE = /timeout|timed out/i

/**
 * Inherit Phase-0 dead-host verdicts that were proven by transport TIMEOUTS: pre-trip the v9 breaker so the
 * sweep never re-pays a tarpit's timeouts (zero network, fail fast) and emit ONE `host.quarantined` per origin.
 * Edge-protected/401-wall/fast-failing (5xx) verdicts are left alone: those hosts answer quickly and v9 may still probe them.
 */
export function seedV9BreakerFromPriorQuarantine(breaker: HostTimeoutBreaker, prior: readonly V9PriorQuarantine[], approvedOrigins: readonly string[],
  emit: (message: string, detail: Record<string, string | number>) => void): void {
  const approved = new Set(approvedOrigins.map(normalizeBreakerOrigin))
  for (const q of prior) {
    const key = normalizeBreakerOrigin(q.origin)
    if (q.source !== 'phase0_dead_host' || !TIMEOUT_DETAIL_RE.test(q.detail) || !approved.has(key) || breaker.check(key).quarantined) continue
    let rec: ReturnType<HostTimeoutBreaker['recordTimeout']> | undefined
    for (let i = 0; i < breaker.maxConsecutiveTimeouts; i += 1) rec = breaker.recordTimeout(key, `inherited from ${q.source}: ${q.detail}`)
    if (rec?.newlyQuarantined) emit(`Quarantined ${key} before the v9 sweep (${q.source}: ${q.detail.slice(0, 120)}); further probes fail fast.`,
      { origin: key, consecutiveTimeouts: rec.count, reason: rec.reason ?? 'consecutive request timeouts', source: q.source, requestTimeoutMs: breaker.requestTimeoutMs })
  }
}

// ---------------------------------------------------------------------------------------------
// Pure-v9 Report / Workflow parity (no v8 workers on a v9 run: v9 owns coverage, steps, threat model, rounds)
// ---------------------------------------------------------------------------------------------

/** Coverage cell v9 reports to the host. `category` is the finding taxonomy category; the HOST maps it to an OWASP cell. */
export interface V9CoverageEntry {
  readonly origin: string; readonly category: string; readonly status: 'reported' | 'no_issue_found' | 'needs_follow_up'
  readonly summary: string; readonly linkedFindingId?: string; readonly proofGapReason?: string
  readonly route?: string; readonly exchangeIds?: readonly string[]
}
/** Host coverage sink (orchestration owns `upsertCoverageEntry` + scope gating; v9 never imports orchestration). */
export type V9CoverageRecorder = (run: Run, assignmentId: string, entry: V9CoverageEntry) => void

/** Default OWASP cell for an origin-level v9 sweep close-out (v9 hunts authorization / invariant chains). */
export const V9_SWEEP_COVERAGE_CATEGORY = 'broken-access-control'
const MAX_SWEEP_EXCHANGE_IDS = 3

export interface V9CoverageLedger {
  /** Report one cell (advisory: never throws into the engine; host errors become one structured event). */
  report(entry: V9CoverageEntry): void
  /** Close out every probed approved origin v9 recorded no cell for (`no_issue_found` on a clean sweep, else a proof gap). */
  closeSweep(approvedOrigins: readonly string[], exchanges: readonly RecordedRequestExchange[], outcome: { completed: boolean; terminationReason: string }): number
}

export function createV9CoverageLedger(
  host: Pick<LiveRunGraph, 'storage' | 'recordCoverage'>, run: Run, assignmentId: string,
): V9CoverageLedger {
  const touchedOrigins = new Set<string>()
  const report = (entry: V9CoverageEntry): void => {
    if (!host.recordCoverage) return
    touchedOrigins.add(entry.origin.toLowerCase())
    try { host.recordCoverage(run, assignmentId, entry) } catch (err) {
      try { host.storage.event(run.id, 'v9.option7.coverage_error', `v9 coverage cell rejected for ${entry.origin}: ${(err instanceof Error ? err.message : String(err)).slice(0, 240)}`, { origin: entry.origin, category: entry.category, status: entry.status }) } catch { /* ignore if closed */ }
    }
  }
  return {
    report,
    closeSweep: (approvedOrigins, exchanges, outcome) => {
      let closed = 0
      for (const origin of approvedOrigins) {
        const key = origin.toLowerCase()
        if (touchedOrigins.has(key)) continue
        const onOrigin = exchanges.filter(ex => ex.origin.toLowerCase() === key)
        if (onOrigin.length === 0) continue
        const exchangeIds = onOrigin.filter(ex => ex.status > 0 && ex.status < 500).map(ex => ex.exchangeId).slice(0, MAX_SWEEP_EXCHANGE_IDS)
        const clean = outcome.completed && exchangeIds.length > 0
        report({
          origin, category: V9_SWEEP_COVERAGE_CATEGORY, status: clean ? 'no_issue_found' : 'needs_follow_up',
          summary: `Option 7 v9 swept ${onOrigin.length} live exchange(s) on this origin; no candidate chain reached confirmation-kernel confirmation (${outcome.terminationReason}).`,
          ...(clean ? {} : { proofGapReason: exchangeIds.length === 0 ? 'v9_sweep_no_answered_exchange' : `v9_sweep_${outcome.terminationReason}` }),
          ...(exchangeIds.length > 0 ? { exchangeIds } : {}),
        })
        closed += 1
      }
      return closed
    },
  }
}

const OPEN_STEP_STATUSES: ReadonlySet<string> = new Set(['pending', 'ready', 'blocked', 'running'])
const CONSUMABLE_STEP_STATUSES: ReadonlySet<string> = new Set(['pending', 'ready', 'running'])

/**
 * Settle Phase-0 / white-box seeded chain steps at v9 close: steps v9 consumed (bridged as `step:<id>` code-audit
 * hypotheses onto a triaged asset) become `complete` (owned by the v9 worker); every other open step is `canceled`
 * so Workflow `queuedSteps` drains and the Report counts only genuinely-untested steps.
 */
export function settleV9SeededSteps(storage: Store, run: Run, assignmentId: string, assets: readonly Pick<CrownJewelAsset, 'codeAuditHypotheses'>[] | null): { completed: number; canceled: number } {
  const consumed = new Set<string>()
  for (const asset of assets ?? []) for (const h of asset.codeAuditHypotheses ?? []) if (h.id.startsWith('step:')) consumed.add(h.id.slice('step:'.length))
  let completed = 0, canceled = 0
  const goalRevision = storage.run(run.id).goalRevision
  for (const step of storage.listChainSteps(run.id, goalRevision)) {
    if (!OPEN_STEP_STATUSES.has(step.status)) continue
    if (consumed.has(step.id) && CONSUMABLE_STEP_STATUSES.has(step.status)) {
      if (step.status !== 'running') storage.updateChainStep(step.id, { status: 'running', assignedWorkerId: assignmentId })
      storage.updateChainStep(step.id, { status: 'complete', assignedWorkerId: assignmentId }); completed += 1
    } else { storage.updateChainStep(step.id, { status: 'canceled' }); canceled += 1 }
  }
  if (completed + canceled > 0) storage.event(run.id, 'v9.option7.steps_settled', `Option 7 v9 settled seeded steps: ${completed} investigated, ${canceled} not selected by asset triage.`, { completed, canceled, assignmentId })
  return { completed, canceled }
}

const MAX_THREAT_MODEL_ENTRIES = 50

/** Persist v9's triaged crown-jewel assets as per-origin threat-model entries (the Report's Threat Model section). */
export function persistV9ThreatModel(storage: Store, run: Run, assets: readonly CrownJewelAsset[], approvedOrigins: readonly string[], confirmedOrigins: ReadonlySet<string>): number {
  const byOrigin = new Map<string, CrownJewelAsset[]>(), canonical = new Map(approvedOrigins.map(o => [o.toLowerCase(), o] as const))
  for (const key of canonical.keys()) byOrigin.set(key, [])
  for (const asset of assets) for (const origin of asset.origins) { const k = origin.toLowerCase(); byOrigin.set(k, [...(byOrigin.get(k) ?? []), asset]) }
  const entries = [...byOrigin.entries()].map(([key, list]) => {
    const origin = canonical.get(key) ?? key
    const top = Math.max(0, ...list.map(a => a.score))
    const riskTier = confirmedOrigins.has(key) ? 'critical' as const : top >= 2_000 ? 'high' as const : top >= 100 ? 'medium' as const : 'low' as const
    const invariants = [...new Set(list.flatMap(a => a.invariants.map(i => i.kind)))]
    const rationale = list.length === 0 ? 'Approved origin; no crown-jewel asset was triaged here by Option 7 v9.'
      : `Option 7 v9 triaged ${list.length} crown-jewel asset(s): ${list.slice(0, 3).map(a => a.title).join('; ')}${invariants.length ? ` · invariants: ${invariants.slice(0, 5).join(', ')}` : ''}.`
    return { origin, riskTier, surfaceTags: [...new Set(list.map(a => a.category))].slice(0, 8), rationale: rationale.slice(0, 480), top }
  }).sort((a, b) => b.top - a.top || a.origin.localeCompare(b.origin)).slice(0, MAX_THREAT_MODEL_ENTRIES)
  if (entries.length === 0) return 0
  storage.saveThreatModel(storage.run(run.id), entries.map(({ top: _top, ...e }) => e), `Option 7 v9 asset triage ranked ${entries.length} origin(s) from ${assets.length} crown-jewel asset(s).`)
  return entries.length
}

const WAVE2_ROUND_MARKER_RE = /^Wave-2 deep-dive continuation \(round (\d+)\)/

/** Wave-2 round named by the engine's host-authored continuation prompt (0 for Wave 1 turns). */
export function v9Wave2RoundOf(messages: readonly { readonly role: string; readonly content: string }[]): number {
  for (const m of messages) {
    if (m.role !== 'user') continue
    const hit = WAVE2_ROUND_MARKER_RE.exec(m.content)
    if (hit) return Number(hit[1])
  }
  return 0
}

/** `run.roundNo` for a v9 run: Wave 1 is round 1, Wave-2 round N is round 1 + N (monotonic; one event per new round). */
export function createV9RoundTracker(storage: Store, runId: string): { observe(wave2Round: number): void } {
  let highest = -1
  return {
    observe: wave2Round => {
      if (!Number.isInteger(wave2Round) || wave2Round < 0 || wave2Round <= highest) return
      highest = wave2Round
      try {
        const roundNo = 1 + wave2Round, current = storage.run(runId)
        if (current.roundNo < roundNo) storage.updateRun(runId, { roundNo })
        if (wave2Round > 0) storage.event(runId, 'v9.option7.wave2_round', `Option 7 v9 Wave-2 deep-dive round ${wave2Round} started (run round ${roundNo}).`, { wave: 2, wave2Round, roundNo })
      } catch { /* round telemetry is cosmetic; never break the engine */ }
    },
  }
}
