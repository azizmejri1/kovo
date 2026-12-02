/**
 * V9 live-seam helpers (split out of `live-adapters.ts` to keep it under the layer file cap):
 * the broker `Grant` for a v9 run (scope/tier/approval callbacks + lossless denial audit meta),
 * the public Tier-3 state-change policy, planner dead-host inheritance for the per-host breaker,
 * and finalize-time per-origin coverage facts.
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { authorizeStateChange, type StateChangeApprovalContext } from '../boundary/transport/approval-judge.ts'
import type { BrokerAuditMeta, Grant } from '../boundary/transport/broker.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { Assignment, Run } from '../store.ts'
import { findDeterministicHeaderViolation, normalizeOriginAllowlist, personaAllowsOrigin, V9BrokerPolicyRejection } from './broker-policy.ts'
import { hostCoverageOutcome, normalizeBreakerOrigin, type HostTimeoutBreaker } from './host-timeout-breaker.ts'
import type { V9LiveSeamHost } from './live-adapters.ts'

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
function authorizePublicStateChange(host: V9LiveSeamHost, f: Run, assignmentId: string, secrets: readonly NamedSecret[], denied: Set<string>,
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

export function buildV9Grant(host: V9LiveSeamHost, run: Run, assignmentId: string, personas: Map<string, ResolvedPersona>, secrets: NamedSecret[]): Grant {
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
        if (allowLocalLab) return process.env.KOVO_ALLOW_LOCAL_LAB === '1' && f.capabilityTier >= 3 && (f.approvalPolicy ?? 'auto_review') !== 'strict'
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
export function markV9InvestigationPhase(host: Pick<V9LiveSeamHost, 'storage'>, run: Run): void {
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
  const violation = findDeterministicHeaderViolation(headers)
  if (violation) throw new V9BrokerPolicyRejection({ reason: violation.reason, origin, header: violation.header, ...(personaHandle !== undefined ? { principalId: personaHandle } : {}) })
}

/** Per-origin coverage at finalize: fact per probed/quarantined approved origin + closed per-asset investigation (`failed` if quarantined). */
export function recordV9OriginCoverage(host: V9LiveSeamHost, run: Run, primary: Assignment, breaker: HostTimeoutBreaker, secrets: readonly NamedSecret[]): void {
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
export interface V9PriorQuarantine { readonly origin: string; readonly source: string; readonly detail: string }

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
