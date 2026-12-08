/**
 * Trace-proof compiler persona resolution: attacker inference, privilege ranking, per-step persona choice,
 * and cross-owner setup detection.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import { isAnonReplayPersona } from '../../core/auth/replay-sentinel-header.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../../persona-privilege.ts'
import {
  type CrossTenantOwnerCandidate,
  isCrossTenantOwnerEligible,
  isCrossTenantOwnerPair,
} from '../script/agent-script-proof.ts'
import { isCreateShapedExchange } from '../script/trace-proof-unique-fresh.ts'
import { isReadExchange } from './trace-proof-compiler-constants.ts'
import type {
  CrossOwnerCompileCtx,
  ExploitTraceSubmission,
  StepPlan,
} from './trace-proof-compiler-types.ts'

export function tracePersonaCandidate(
  handle: string,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
): CrossTenantOwnerCandidate {
  const m = metaByHandle?.get(handle)
  return m ? { ...m, handle } : { handle }
}
export function isCrossOwnerTracePersona(
  handle: string | undefined,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
  crossOwner: CrossOwnerCompileCtx | undefined,
): boolean {
  if (!handle || !crossOwner?.allow) return false
  return isCrossTenantOwnerEligible({
    actor: tracePersonaCandidate(handle, metaByHandle),
    vulnClass: crossOwner.vulnClass,
    ...(crossOwner.oracleFamily !== undefined ? { oracleFamily: crossOwner.oracleFamily } : {}),
    ...(crossOwner.targetTenant !== undefined ? { targetTenant: crossOwner.targetTenant } : {}),
  })
}
function classifyTracePersona(
  handle: string,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
) {
  return classifyPersonaMetadata(metaByHandle?.get(handle) ?? { handle })
}
function personaPrivilegeRank(
  handle: string,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): number {
  const inAllowed = !allowedSet || allowedSet.has(handle)
  const cls = classifyTracePersona(handle, metaByHandle)
  if (!cls.elevated && !cls.multiTenant && !cls.revokedStale) return inAllowed ? 0 : 2
  if (cls.multiTenant) return allowMultiTenant ? (inAllowed ? 1 : 3) : inAllowed ? 4 : 5
  if (cls.revokedStale) return inAllowed ? 4 : 5
  if (isCrossOwnerTracePersona(handle, metaByHandle, crossOwner)) return inAllowed ? 1 : 3
  return inAllowed ? 6 : 7
}
export function isDisallowedRootPersona(
  handle: string,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): boolean {
  const cls = classifyTracePersona(handle, metaByHandle)
  const elevatedBlocked =
    cls.elevated && !isCrossOwnerTracePersona(handle, metaByHandle, crossOwner)
  return Boolean(
    (allowedSet && !allowedSet.has(handle)) ||
    elevatedBlocked ||
    (!allowMultiTenant && cls.multiTenant),
  )
}
export function inferAttackerPersona(
  traceCandidates: Array<string | undefined>,
  allowedPersonas: string[] | undefined,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  const pickBest = (list: readonly string[]): { handle: string; rank: number } | undefined => {
    if (!list.length) return undefined
    let best = list[0]!,
      bestRank = personaPrivilegeRank(best, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
    for (let i = 1; i < list.length; i += 1) {
      const cand = list[i]!,
        rank = personaPrivilegeRank(cand, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
      if (rank < bestRank) {
        best = cand
        bestRank = rank
      }
    }
    return { handle: best, rank: bestRank }
  }
  const traceUnique: string[] = []
  for (const raw of traceCandidates) {
    const t = raw?.trim()
    if (t && !traceUnique.includes(t)) traceUnique.push(t)
  }
  if (
    traceUnique[0] &&
    isCrossOwnerTracePersona(traceUnique[0], metaByHandle, crossOwner) &&
    (!allowedSet || allowedSet.has(traceUnique[0]))
  ) {
    return traceUnique[0]
  }
  const tracePick = pickBest(traceUnique)
  if (tracePick && tracePick.rank <= 1) return tracePick.handle
  const allowedLowPriv = (allowedPersonas ?? [])
    .map(p => p.trim())
    .filter(p => {
      if (!p) return false
      const cls = classifyTracePersona(p, metaByHandle)
      return (
        (!cls.elevated || isCrossOwnerTracePersona(p, metaByHandle, crossOwner)) &&
        !cls.revokedStale &&
        (!cls.multiTenant || allowMultiTenant)
      )
    })
  const allowedPick = pickBest(allowedLowPriv)
  if (allowedPick && (!tracePick || allowedPick.rank < tracePick.rank)) return allowedPick.handle
  return tracePick?.handle
}
export function resolveStepPersona(
  p: StepPlan,
  isRoot: boolean,
  attackerPersona: string | undefined,
  allowedSet: ReadonlySet<string> | undefined,
  allowMultiTenant: boolean,
  warnings: string[],
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  if (p.omitPersona) return undefined
  const raw = p.exchange.persona?.trim()
  if (!isRoot) return raw || undefined
  if (!raw) return attackerPersona
  if (
    attackerPersona &&
    raw !== attackerPersona &&
    isDisallowedRootPersona(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner) &&
    personaPrivilegeRank(attackerPersona, allowedSet, allowMultiTenant, metaByHandle, crossOwner) <
      personaPrivilegeRank(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner)
  ) {
    warnings.push(
      `Root hop ${p.hopId} persona "${raw}" replaced with lower-privilege attackerPersona "${attackerPersona}".`,
    )
    return attackerPersona
  }
  return raw
}
export const sameControlAccount = (a?: string, b?: string): boolean => {
  const na = (a ?? '').trim().toLowerCase(),
    nb = (b ?? '').trim().toLowerCase()
  if (!na || !nb) return true
  return na === nb || na.split('__')[0] === nb.split('__')[0]
}
/**
 * Audit #8 D1 owner-setup candidates: a non-terminal 2xx mutation by a named owner persona of a DIFFERENT account than the
 * terminal actor, either explicitly tagged by the v9 emitter (`ownerSetupExchangeIds`) or create-shaped. Elevated,
 * multi-tenant, revoked/stale, and non-allowlisted owners never provision a victim object (privilege rank must be 0).
 */
/** Same handle rule as the v9 emitter's `MULTI_TENANT_HANDLE_RE` (tenant-variant `acct__tenant` / dual / multi-tenant handles never own a setup hop). */
const OWNER_MULTI_TENANT_HANDLE_RE =
  /(?:^|[_-])(?:dual|multi[_-]?tenant|cross[_-]?tenant)(?:[_-]|$)|__/i
export function detectOwnerSetupCandidates(
  plans: readonly StepPlan[],
  terminalIdx: number,
  submission: ExploitTraceSubmission,
  allowedSet: ReadonlySet<string> | undefined,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
  allowCrossTenantOwner = false,
): Set<number> {
  const out = new Set<number>(),
    tagged = new Set(submission.ownerSetupExchangeIds ?? [])
  const termActor =
    plans[terminalIdx]?.exchange.persona?.trim() || submission.attackerPersona?.trim()
  if (isAnonReplayPersona(termActor)) return out
  for (let i = 0; i < terminalIdx; i += 1) {
    const p = plans[i]!,
      ex = p.exchange,
      owner = ex.persona?.trim(),
      method = (ex.method || 'GET').toUpperCase()
    if (
      p.omitPersona ||
      !owner ||
      isAnonReplayPersona(owner) ||
      sameControlAccount(owner, termActor)
    )
      continue
    if (isReadExchange(ex) || ex.status < 200 || ex.status >= 300) continue
    if (!tagged.has(ex.exchangeId) && !isCreateShapedExchange(method, ex.pathAndQuery, ex.status))
      continue
    if (OWNER_MULTI_TENANT_HANDLE_RE.test(owner)) continue
    if (
      personaPrivilegeRank(owner, allowedSet, false, metaByHandle) === 0 ||
      (allowCrossTenantOwner &&
        isCrossTenantOwnerPair(
          tracePersonaCandidate(owner, metaByHandle),
          tracePersonaCandidate(termActor!, metaByHandle),
        ))
    ) {
      out.add(i)
    }
  }
  return out
}
/** Keep only owner-setup hops whose owner differs from a non-elevated (or cross-tenant single-tenant owner) attacker that IS the terminal actor; record every decision. */
export function finalizeOwnerSetup(
  plans: readonly StepPlan[],
  cands: ReadonlySet<number>,
  submission: ExploitTraceSubmission,
  termActor: string | undefined,
  attackerPersona: string | undefined,
  metaByHandle: ReadonlyMap<string, PersonaMetadataInput> | undefined,
  warnings: string[],
  crossOwner?: CrossOwnerCompileCtx,
): Set<number> {
  const out = new Set<number>()
  const attackerCls = attackerPersona ? classifyTracePersona(attackerPersona, metaByHandle) : null
  const attackerOk = Boolean(
    attackerPersona &&
    !isAnonReplayPersona(attackerPersona) &&
    sameControlAccount(termActor, attackerPersona) &&
    (!attackerCls?.elevated || isCrossOwnerTracePersona(attackerPersona, metaByHandle, crossOwner)),
  )
  for (const i of [...cands].sort((a, b) => a - b)) {
    const owner = plans[i]!.exchange.persona!.trim()
    if (!attackerOk || sameControlAccount(owner, attackerPersona)) continue
    const ownerCls = classifyTracePersona(owner, metaByHandle)
    if (
      (ownerCls.elevated || attackerCls?.elevated) &&
      !isCrossTenantOwnerPair(
        tracePersonaCandidate(owner, metaByHandle),
        tracePersonaCandidate(attackerPersona!, metaByHandle),
      )
    )
      continue
    out.add(i)
    warnings.push(
      `Owner-setup hop ${plans[i]!.hopId} replays as owner persona "${owner}" (role: setup); attackerPersona "${attackerPersona}" stays the terminal probe actor.`,
    )
  }
  const kept = new Set([...out].map(i => plans[i]!.exchange.exchangeId))
  for (const id of submission.ownerSetupExchangeIds ?? [])
    if (!kept.has(id))
      warnings.push(
        `ownerSetup tag on exchange "${id}" ignored (not a cross-actor non-elevated 2xx mutation before a different non-elevated terminal actor).`,
      )
  return out
}
