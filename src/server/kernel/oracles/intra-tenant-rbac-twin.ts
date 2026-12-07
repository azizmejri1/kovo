/**
 * C26-W2 disposable twin-fixture control for a destructive intra-tenant RBAC REST `DELETE` (pure, sync, fail-closed).
 * A same-path privileged DELETE would consume the probe's target, so the privileged persona instead deletes a DISTINCT
 * twin entity (`fixture_priv`) on the exact same literal REST path as the probe's target (`fixture_target`), modulo the
 * entity-id segment alone. Attestation is transcript-derived: each entity's earliest host-recorded mention (request or
 * response) must be its own fresh server-minted 2xx `POST` to that collection by a named, non-attacker principal of the
 * probe's tenant on the probe's origin, with no non-denied mutation referencing it before the DELETE that consumes it.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { collectSubjectIds, containsToken, credKey, extractTargetHint } from './intra-tenant-rbac-helpers.ts'
import type { IntraTenantRbacExchange as Ex } from './intra-tenant-rbac.ts'
import { safeSerialize } from './tenancy-visibility.ts'

export type DisposableTwinResult =
  | { readonly ok: true; readonly targetId: string; readonly privId: string }
  | { readonly ok: false; readonly code: string }

const no = (code: string): DisposableTwinResult => ({ ok: false, code })
const ok2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const dec = (s: string): string | null => {
  try { return decodeURIComponent(s).trim().toLowerCase() } catch { return null }
}
/** R3-05 review: decoded literal path segments; null on a malformed escape or a dot / slash-smuggling segment. */
function segs(pq: string): string[] | null {
  const out: string[] = []
  for (const raw of (pq.split(/[?#]/)[0] ?? '').split('/')) {
    const s = raw ? dec(raw) : ''
    if (s === null || s === '.' || s === '..' || s.includes('/') || s.includes('\\')) return null
    if (s) out.push(s)
  }
  return out
}
const reqMentions = (f: FactExchange, id: string): boolean =>
  (segs(f.pathAndQuery) ?? []).includes(id) ||
  containsToken(`${dec(f.pathAndQuery) ?? f.pathAndQuery} ${f.requestBody ?? ''} ${safeSerialize(f.requestJson ?? null)}`, id)
const mentions = (f: FactExchange, id: string): boolean =>
  f.objectIds.includes(id) || reqMentions(f, id) || collectSubjectIds(f.responseJson).has(id)
/** Literal REST keys differ only in the entity-id segment: blank exactly that segment (NUL cannot occur in a path). */
const canon = (s: string, id: string): string =>
  s
    .split('/')
    .map(seg => (seg.trim().toLowerCase() === id ? '\u0000' : seg))
    .join('/')
/** Server-minted primary id: the response root (or its single wrapper object) carries `id` / `_id` / `uuid`. */
function primaryId(json: unknown, id: string): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const o = json as Record<string, unknown>, vals = Object.values(o)
  const hit = (r: Record<string, unknown>) =>
    ['id', '_id', 'uuid'].some(k => (typeof r[k] === 'string' || typeof r[k] === 'number') && dec(String(r[k])) === id)
  const w = vals.length === 1 ? vals[0] : null
  return hit(o) || Boolean(w && typeof w === 'object' && !Array.isArray(w) && hit(w as Record<string, unknown>))
}

function twinMinted(
  graph: EvidenceFactGraph,
  id: string,
  collection: string,
  tenant: string,
  pf: FactExchange,
  by: number,
): boolean {
  const m = graph.exchanges.find(f => mentions(f, id))
  if (!m || m.seq >= by || m.method !== 'POST' || !ok2xx(m) || m.tenant !== tenant || m.origin !== pf.origin) return false
  if (m.canonicalActor === null || m.canonicalActor === pf.canonicalActor) return false
  // R3-05 review: a fresh server-minted create on the delete's own collection (never an upsert / FK echo / PATCH).
  if (segs(m.pathAndQuery)?.join('/') !== collection || reqMentions(m, id) || !primaryId(m.responseJson, id)) return false
  // R3-05 review: no non-denied mutation (e.g. ownership transfer) touches the fixture before its consuming DELETE.
  const touched = graph.exchanges.some(f => f.seq > m.seq && f.seq < by && !f.isReadOperation
    && !(typeof f.status === 'number' && f.status >= 400) && mentions(f, id))
  const mk = credKey(m)
  return !touched && (!mk || mk !== credKey(pf))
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
  const hp = extractTargetHint(priv as Ex, privF), ht = extractTargetHint(probe as Ex, pf)
  const tp = hp && dec(hp), tt = ht && dec(ht), ps = segs(privF.pathAndQuery), qs = segs(pf.pathAndQuery)
  if (!hp || !ht || !tp || !tt || !ps || !qs) return no('disposable_twin_unattested')
  if (tp === tt || ps.includes(tt) || qs.includes(tp)) return no('disposable_twin_entity_collision')
  // R3-05 review: literal path equality modulo the id slot (templates fold numeric/uuid parents to `:id`).
  const slot = qs.indexOf(tt)
  const sameTemplate =
    privF.method === 'DELETE' &&
    pf.method === 'DELETE' &&
    privF.transport === 'rest' &&
    pf.transport === 'rest' &&
    privF.origin === pf.origin &&
    canon(privF.operationKey, hp) === canon(pf.operationKey, ht) &&
    canon(privF.pathTemplate, hp) === canon(pf.pathTemplate, ht) &&
    canon(privF.opId, hp) === canon(pf.opId, ht) &&
    slot >= 0 &&
    ps.length === qs.length &&
    ps.every((s, i) => (i === slot ? s === tp : s === qs[i])) &&
    (privF.pathAndQuery.split('?')[1] ?? '') === (pf.pathAndQuery.split('?')[1] ?? '') &&
    safeSerialize(privF.requestJson ?? privF.requestBody) === safeSerialize(pf.requestJson ?? pf.requestBody)
  if (!sameTemplate) return no('disposable_twin_operation_mismatch')
  const col = qs.slice(0, slot).join('/')
  const attested =
    twinMinted(graph, tp, col, tenant, pf, privF.seq) && twinMinted(graph, tt, col, tenant, pf, pf.seq)
  return attested ? { ok: true, targetId: tt, privId: tp } : no('disposable_twin_unattested')
}

/** The before readback must be a 2xx read of the probe's own literal resource path (never the twin, never aliased). */
export const twinReadbackBound = (bFact: FactExchange, pf: FactExchange): boolean => {
  const b = segs(bFact.pathAndQuery), p = segs(pf.pathAndQuery)
  return bFact.isReadOperation && ok2xx(bFact) && b !== null && p !== null && b.join('/') === p.join('/')
}
