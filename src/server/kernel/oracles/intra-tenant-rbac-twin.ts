/**
 * C26-W2 disposable twin-fixture control for a destructive intra-tenant RBAC REST `DELETE` (pure, sync, fail-closed).
 * A same-path privileged DELETE would consume the probe's target, so the privileged persona instead deletes a DISTINCT
 * twin entity (`fixture_priv`) on the exact same canonical operation template as the probe's target (`fixture_target`).
 * Attestation is transcript-derived: each entity's earliest host-recorded mention must be its own fresh 2xx create by a
 * named, non-attacker principal of the probe's tenant, on the probe's origin, before the DELETE that consumes it.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  collectSubjectIds,
  credKey,
  extractTargetHint,
  pathHasSegment,
} from './intra-tenant-rbac-helpers.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'

export type DisposableTwinResult =
  | { readonly ok: true; readonly targetId: string; readonly privId: string }
  | { readonly ok: false; readonly code: string }

const no = (code: string): DisposableTwinResult => ({ ok: false, code })
const ok2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const mentions = (f: FactExchange, id: string): boolean =>
  f.objectIds.includes(id) ||
  pathHasSegment(f.pathAndQuery, id) ||
  collectSubjectIds(f.responseJson).has(id)
/** Literal REST keys differ only in the entity-id segment: blank exactly that segment (NUL cannot occur in a path). */
const canon = (s: string, id: string): string =>
  s
    .split('/')
    .map(seg => (seg.trim().toLowerCase() === id ? '\u0000' : seg))
    .join('/')

function twinMinted(
  graph: EvidenceFactGraph,
  id: string,
  tenant: string,
  pf: FactExchange,
  by: number,
): boolean {
  const m = graph.exchanges.find(f => mentions(f, id))
  if (
    !m ||
    m.seq >= by ||
    m.isReadOperation ||
    !ok2xx(m) ||
    m.tenant !== tenant ||
    m.origin !== pf.origin
  )
    return false
  if (m.canonicalActor === null || m.canonicalActor === pf.canonicalActor) return false
  const mk = credKey(m)
  return collectSubjectIds(m.responseJson).has(id) && (!mk || mk !== credKey(pf))
}

/**
 * Validate `privF` as a disposable twin of the REST DELETE probe `pf` (caller has already bound tenant, persona,
 * role rank, credential fingerprint, and seq order). Returns both entity ids for readback binding on success.
 */
export function evaluateDisposableTwin(
  graph: EvidenceFactGraph,
  priv: Pick<Ex, 'path'>,
  privF: FactExchange,
  probe: Pick<Ex, 'path'>,
  pf: FactExchange,
  tenant: string,
): DisposableTwinResult {
  // extractTargetHint reads only `.path`.
  const tp = extractTargetHint(priv as Ex, privF)
  const tt = extractTargetHint(probe as Ex, pf)
  if (!tp || !tt) return no('disposable_twin_unattested')
  if (tp === tt || pathHasSegment(privF.pathAndQuery, tt) || pathHasSegment(pf.pathAndQuery, tp)) {
    return no('disposable_twin_entity_collision')
  }
  const sameTemplate =
    privF.method === 'DELETE' &&
    pf.method === 'DELETE' &&
    privF.transport === 'rest' &&
    pf.transport === 'rest' &&
    privF.origin === pf.origin &&
    pathHasSegment(privF.pathAndQuery, tp) &&
    pathHasSegment(pf.pathAndQuery, tt) &&
    canon(privF.operationKey, tp) === canon(pf.operationKey, tt) &&
    canon(privF.pathTemplate, tp) === canon(pf.pathTemplate, tt) &&
    canon(privF.opId, tp) === canon(pf.opId, tt) &&
    (privF.pathAndQuery.split('?')[1] ?? '') === (pf.pathAndQuery.split('?')[1] ?? '')
  if (!sameTemplate) return no('disposable_twin_operation_mismatch')
  const attested =
    twinMinted(graph, tp, tenant, pf, privF.seq) && twinMinted(graph, tt, tenant, pf, pf.seq)
  return attested ? { ok: true, targetId: tt, privId: tp } : no('disposable_twin_unattested')
}

/** The before readback must be a 2xx read of the probe's own minted target, never of the privileged twin. */
export const twinReadbackBound = (
  bFact: FactExchange,
  twin: { readonly targetId: string; readonly privId: string },
): boolean =>
  bFact.isReadOperation &&
  ok2xx(bFact) &&
  pathHasSegment(bFact.pathAndQuery, twin.targetId) &&
  !pathHasSegment(bFact.pathAndQuery, twin.privId)
