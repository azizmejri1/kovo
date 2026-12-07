/**
 * C26-W2 disposable twin-fixture control for a destructive intra-tenant RBAC REST `DELETE` (pure, sync, fail-closed).
 * A same-path privileged DELETE would consume the probe's target, so the privileged persona instead deletes a DISTINCT
 * twin entity (`fixture_priv`) on the exact same literal REST path as the probe's target (`fixture_target`), modulo the
 * entity-id segment alone. Attestation is transcript-derived: each entity's earliest host-recorded mention (request or
 * response) must be its own fresh server-minted 2xx `POST` to that collection by a named, non-attacker principal of the
 * probe's tenant on the probe's origin, with no non-denied mutation referencing it before the DELETE that consumes it.
 * R3-05 F6: a multiplexed RPC (tRPC / GraphQL / Next-Action) mutation probe admits the same twin when the control is the
 * identical literal operation whose request body differs in exactly one entity-id leaf, and both ids are fresh mints of
 * one shared create operation (the RPC analogue of the REST collection binding).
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
/**
 * Server-minted primary id: the response root, or an object reached through at most `wraps` single-key wrappers
 * (REST: 1; RPC envelopes such as `result.data.json` / `data.<field>`: 4), carries `id` / `_id` / `uuid`.
 */
function primaryId(json: unknown, id: string, wraps: number): boolean {
  let n = json
  for (let d = 0; d <= wraps; d++) {
    if (!n || typeof n !== 'object' || Array.isArray(n)) return false
    const o = n as Record<string, unknown>, vals = Object.values(o)
    if (['id', '_id', 'uuid'].some(k => (typeof o[k] === 'string' || typeof o[k] === 'number') && dec(String(o[k])) === id)) return true
    n = vals.length === 1 ? vals[0] : null
  }
  return false
}

/** The fixture's earliest mention when it is a fresh, untouched, server-minted create by a named non-attacker peer. */
function twinMint(graph: EvidenceFactGraph, id: string, tenant: string, pf: FactExchange, by: number, wraps: number) {
  const m = graph.exchanges.find(f => mentions(f, id))
  if (!m || m.seq >= by || m.method !== 'POST' || m.isReadOperation || !ok2xx(m) || m.tenant !== tenant || m.origin !== pf.origin) return null
  if (m.canonicalActor === null || m.canonicalActor === pf.canonicalActor) return null
  // R3-05 review: a fresh server-minted create (never an upsert / FK echo / PATCH / client-chosen id).
  if (reqMentions(m, id) || !primaryId(m.responseJson, id, wraps)) return null
  // R3-05 review: no non-denied mutation (e.g. ownership transfer) touches the fixture before its consuming DELETE.
  const touched = graph.exchanges.some(f => f.seq > m.seq && f.seq < by && !f.isReadOperation
    && !(typeof f.status === 'number' && f.status >= 400) && mentions(f, id))
  const mk = credKey(m)
  return !touched && (!mk || mk !== credKey(pf)) ? m : null
}

const RPC_TRANSPORTS: ReadonlySet<string> = new Set(['trpc', 'graphql', 'next-action'])
/** Probes eligible for a disposable-twin control: a REST `DELETE`, or a multiplexed RPC `POST` mutation. */
export const disposableTwinProbe = (pf: FactExchange): boolean =>
  pf.transport === 'rest' ? pf.method === 'DELETE' : RPC_TRANSPORTS.has(pf.transport) && pf.method === 'POST' && !pf.isReadOperation

type Leaf = string | number
/** Structural diff: `[]` when equal, the differing scalar leaf pairs otherwise, `null` on any shape / type drift. */
function leafDiff(a: unknown, b: unknown, d = 0): Array<readonly [Leaf, Leaf]> | null {
  if (d > 8) return null
  if (a === b) return []
  const leaf = (v: unknown): v is Leaf => typeof v === 'string' || typeof v === 'number'
  if (leaf(a) && leaf(b)) return typeof a === typeof b ? [[a, b]] : null
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return null
  const ao = a as Record<string, unknown>, bo = b as Record<string, unknown>, ak = Object.keys(ao).sort(), bk = Object.keys(bo).sort()
  if (ak.length !== bk.length || ak.some((k, i) => k !== bk[i])) return null
  const out: Array<readonly [Leaf, Leaf]> = []
  for (const k of ak) {
    const r = leafDiff(ao[k], bo[k], d + 1)
    if (!r) return null
    out.push(...r)
  }
  return out
}

/** R3-05 F6: RPC twin = identical literal operation, bodies differing in exactly one decoded entity-id leaf. */
function evaluateRpcTwin(graph: EvidenceFactGraph, privF: FactExchange, pf: FactExchange, tenant: string): DisposableTwinResult {
  const sameOp = disposableTwinProbe(pf) && privF.transport === pf.transport && privF.method === pf.method
    && !privF.isReadOperation && privF.origin === pf.origin && privF.operationKey === pf.operationKey
    && privF.pathTemplate === pf.pathTemplate && privF.opId === pf.opId && privF.pathAndQuery === pf.pathAndQuery
  const diff = sameOp && privF.requestJson != null && pf.requestJson != null ? leafDiff(privF.requestJson, pf.requestJson) : null
  if (!diff || diff.length !== 1) return no('disposable_twin_operation_mismatch')
  const tp = dec(String(diff[0]![0])), tt = dec(String(diff[0]![1]))
  // Only an entity-id leaf (fact-graph object id) may differ: never a marker, enum, flag, or free-text branch.
  if (!tp || !tt || tp.length < 2 || tt.length < 2 || !privF.objectIds.includes(tp) || !pf.objectIds.includes(tt)) {
    return no('disposable_twin_operation_mismatch')
  }
  if (tp === tt || reqMentions(privF, tt) || reqMentions(pf, tp)) return no('disposable_twin_entity_collision')
  // Both fixtures: fresh mints of ONE shared create operation (distinct from the probed mutation itself).
  const mp = twinMint(graph, tp, tenant, pf, privF.seq, 4), mt = twinMint(graph, tt, tenant, pf, pf.seq, 4)
  const attested = mp !== null && mt !== null && mp.operationKey === mt.operationKey && mp.opId === mt.opId
    && mp.pathTemplate === mt.pathTemplate && mt.operationKey !== pf.operationKey
  return attested ? { ok: true, targetId: tt, privId: tp } : no('disposable_twin_unattested')
}

/**
 * Validate `privF` as a disposable twin of the REST DELETE / RPC mutation probe `pf` (caller has already bound tenant,
 * persona, role rank, credential fingerprint, and seq order). Returns both entity ids for readback binding on success.
 */
export function evaluateDisposableTwin(
  graph: EvidenceFactGraph,
  priv: Pick<Ex, 'path'>,
  privF: FactExchange,
  probe: Pick<Ex, 'path'>,
  pf: FactExchange,
  tenant: string,
): DisposableTwinResult {
  if (pf.transport !== 'rest') return evaluateRpcTwin(graph, privF, pf, tenant)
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
  // R3-05 review: both fixtures are fresh mints on the delete's own collection.
  const inCol = (m: FactExchange | null) => m !== null && segs(m.pathAndQuery)?.join('/') === col
  const attested = inCol(twinMint(graph, tp, tenant, pf, privF.seq, 1)) && inCol(twinMint(graph, tt, tenant, pf, pf.seq, 1))
  return attested ? { ok: true, targetId: tt, privId: tp } : no('disposable_twin_unattested')
}

/**
 * The before readback must be a 2xx read of the probe's own literal resource path (never the twin, never aliased). An RPC
 * probe has no resource path: the read must name the target (never the twin) and return it as a subject on the same origin.
 * R3-05 review: before + after = ONE named non-attacker session (never a no-visibility persona's 404 or attacker's view).
 */
export const twinReadbackBound = (
  bFact: FactExchange, aFact: FactExchange, pf: FactExchange, t: { targetId: string; privId: string },
): boolean => {
  if (!bFact.isReadOperation || !ok2xx(bFact)) return false
  const who = bFact.canonicalActor, k = credKey(bFact)
  if (who === null || who !== aFact.canonicalActor || k !== credKey(aFact) || who === pf.canonicalActor || (k && k === credKey(pf))) {
    return false
  }
  if (pf.transport !== 'rest') {
    return bFact.origin === pf.origin && reqMentions(bFact, t.targetId) && !reqMentions(bFact, t.privId)
      && collectSubjectIds(bFact.responseJson).has(t.targetId)
  }
  const b = segs(bFact.pathAndQuery), p = segs(pf.pathAndQuery)
  return b !== null && p !== null && b.join('/') === p.join('/')
}
