/**
 * Tenancy-canary readback binding for the live verifier (pure, zero transport): the effective kernel mode and the
 * victim before / after readback pair fed to the UNTOUCHED tenancy kernel.
 *
 * Write mode binds `beforeRead` / `afterRead` on the SAME concrete read operation of the victim persona around the
 * probe. A victim create (`POST /tasks`) is never the `beforeRead` of a child readback (`GET /tasks/:id/notes`): that
 * mismatched pair could only ever fail `missing_or_invalid_after_readback`.
 */
import type { TenancyCanaryExchange, TenancyCanaryMode } from '../../kernel/index.ts'
import { sameConcretePathAndQuery } from './live-tenancy-baseline-helpers.ts'

type Ex = TenancyCanaryExchange
interface ReadbackPair {
  readonly beforeRead: Ex | undefined
  readonly afterRead: Ex | undefined
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
const seqOf = (ex: Ex): number => ex.seq ?? 0
const isOk = (ex: Ex): boolean => ex.status >= 200 && ex.status < 300

/**
 * Kernel mode when no secondary-FK plan resolved: a requested `secondary_fk_write` without a plan (no FK pair or no
 * attacker mutation canary on the probe) settles on the probe-derived mode, never on an FK mode with no FK field.
 */
export function fallbackTenancyMode(
  requested: TenancyCanaryMode | undefined,
  probeIsRead: boolean,
  probeMethod: string,
): TenancyCanaryMode {
  if (requested && requested !== 'secondary_fk_write') return requested
  if (probeIsRead) return 'read'
  return probeMethod.toUpperCase() === 'DELETE' ? 'delete' : 'write'
}

/** First exchange of `anc`'s persona after the probe on the same concrete path and query (the anchor's readback). */
export function afterReadFor(all: readonly Ex[], probe: Ex, anc: Ex): Ex | undefined {
  return all.find(
    ex =>
      seqOf(ex) > seqOf(probe) &&
      norm(ex.actorPersona) === norm(anc.actorPersona) &&
      sameConcretePathAndQuery(anc, ex),
  )
}

/**
 * Victim before / after readback pair. A resolved secondary-FK plan keeps its own pair; read mode has none; delete keeps
 * the anchor and its same-path readback. Write mode keeps a read anchor that has a same-path readback; otherwise it binds
 * the victim persona's latest pre-probe 2xx read that has a same-path read after the probe (one echoing the victim
 * canary first). With no such pair, `beforeRead` stays a read anchor or the bare anchor and `afterRead` is left unset
 * (never a non-read exchange), so the kernel fails closed on the missing readback.
 */
export function pickTenancyReadbackPair(p: {
  readonly mode: TenancyCanaryMode
  readonly allExchanges: readonly Ex[]
  readonly probe: Ex
  readonly anchor: Ex | undefined
  readonly secFk: { readonly beforeReadExchange?: Ex; readonly afterReadExchange?: Ex } | null
  readonly canary: string
  readonly isRead: (ex: Ex) => boolean
  readonly echoes: (ex: Ex, canary: string) => boolean
}): ReadbackPair {
  const { mode, allExchanges, probe, anchor } = p
  if (p.secFk)
    return { beforeRead: p.secFk.beforeReadExchange, afterRead: p.secFk.afterReadExchange }
  if (mode === 'read' || !anchor) return { beforeRead: undefined, afterRead: undefined }
  if (mode !== 'write')
    return { beforeRead: anchor, afterRead: afterReadFor(allExchanges, probe, anchor) }
  const readAfter = (before: Ex): Ex | undefined =>
    allExchanges.find(
      ex =>
        seqOf(ex) > seqOf(probe) &&
        norm(ex.actorPersona) === norm(before.actorPersona) &&
        isOk(ex) &&
        p.isRead(ex) &&
        sameConcretePathAndQuery(before, ex),
    )
  const pairOf = (before: Ex): ReadbackPair | null => {
    const after = readAfter(before)
    return after ? { beforeRead: before, afterRead: after } : null
  }
  const anchorIsRead = p.isRead(anchor)
  const own = anchorIsRead ? pairOf(anchor) : null
  if (own) return own
  const reads = allExchanges
    .filter(
      ex =>
        norm(ex.actorPersona) === norm(anchor.actorPersona) &&
        seqOf(ex) < seqOf(probe) &&
        isOk(ex) &&
        p.isRead(ex),
    )
    .reverse()
  const echoing = p.canary ? reads.filter(ex => p.echoes(ex, p.canary)) : []
  for (const before of [...echoing, ...reads]) {
    const pair = pairOf(before)
    if (pair) return pair
  }
  return { beforeRead: anchor, afterRead: undefined }
}
