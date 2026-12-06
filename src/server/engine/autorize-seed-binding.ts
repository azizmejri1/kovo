/**
 * Matrix-sweep seed / anchor slot parity with the `v9.option7` witness factory seed (`layer: engine`, pure).
 *
 * The witness replay (`trace-witness-factory-seed.ts`) anchors every seeded proof on the terminal's TARGET id slot: the
 * minted victim entity is of that slot's kind and that slot is rebound to it. The pre-swarm autorize confirmer used to
 * mint the first kind with a recipe from any path segment (a parent `environment` for `/environments/:id/contacts/:id`)
 * and then rebind the leaf `contactId` slot to it, or probe the ORIGINAL captured object after anchoring a Mode-2
 * baseline on an unrelated list's first id. Both shapes can only reach the kernel as `canary_absent_from_probe_data`.
 * These helpers keep the custody chain bound host-side; the untouched kernel still decides every verdict.
 */
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { extractBaselineObjectIds } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import {
  is2xxStatus,
  rebindFrameEntityId,
  resolveEntityKindHints,
  type SweepRecordedExchange,
} from './autorize-confirm-helpers.ts'
import { inferEntityKindFromPath } from './persona-object-ledger.ts'

/** REST path target slot: the last path segment carrying a vault-classified entity id (the slot `rebindFrameEntityId` patches). */
export interface RestPathTargetSlot {
  readonly value: string
  /** Entity kind of the slot (template param name, else the preceding collection segment); `null` when unresolvable. */
  readonly kind: string | null
}

const pathSegments = (raw: string): string[] =>
  (raw.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
// @syntactic-regex: route-template param grammar (`:contactId`, `{contactId}`, `[contactId]`, `[...slug]`).
const TEMPLATE_PARAM_RE = /^(?::|\{|\[(?:\.\.\.)?)([A-Za-z_][\w-]*)[}\]]?$/
const kindOf = (seg: string): string | null => {
  const k = inferEntityKindFromPath(`/${seg}`)
  return k && k !== 'resource' ? k : null
}

export function restPathTargetSlot(frame: CapturedWireFrame): RestPathTargetSlot | null {
  if (frame.transport !== 'rest' || frame.entityIds.length === 0) return null
  const ids = new Set(frame.entityIds)
  const segs = pathSegments(frame.pathAndQuery).map(decodeURIComponentSafe)
  let idx = -1
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    if (ids.has(segs[i]!)) {
      idx = i
      break
    }
  }
  if (idx < 0) return null
  const tpl = pathSegments(frame.pathTemplate)
  const param = tpl.length === segs.length ? TEMPLATE_PARAM_RE.exec(tpl[idx]!)?.[1] : undefined
  const fromParam = param && !/^(?:id|uuid|guid|key|slug)$/i.test(param) ? kindOf(param) : null
  const prev = idx > 0 ? segs[idx - 1]! : null
  const fromPrev = prev && !ids.has(prev) && !/\d/.test(prev) ? kindOf(prev) : null
  return { value: segs[idx]!, kind: fromParam ?? fromPrev }
}

/**
 * Mode-1 recipe kind hints anchored on the rebound target slot: a REST frame whose target slot kind resolves mints ONLY
 * that kind (a parent / sibling entity rebound into the target slot never names the probed object). Frames without a
 * REST path target (collections, query / GraphQL / tRPC / Next-Action args) keep the ordered `resolveEntityKindHints`.
 */
export function seedKindHints(frame: CapturedWireFrame): string[] {
  const kind = restPathTargetSlot(frame)?.kind
  return kind ? [kind] : resolveEntityKindHints(frame)
}

/**
 * Seeded victim readback pre-check (kernel still decides): a non-2xx readback, or one whose raw body lacks the host-minted
 * canary literal (the bound request reads another object, or the endpoint never projects the seeded field), can only
 * reach the kernel as `canary_absent_from_probe_data` — skip it before any attacker probe. `null` = proceed.
 */
export function victimReadbackReject(
  read: {
    readonly ex: { readonly status: number }
    readonly res: { readonly bodyText?: string }
  } | null,
  canary: string,
): 'mint_victim_readback_failed' | 'victim_readback_lacks_canary' | null {
  if (!read || !is2xxStatus(read.ex.status)) return 'mint_victim_readback_failed'
  return canary.length > 0 && (read.res.bodyText ?? '').includes(canary)
    ? null
    : 'victim_readback_lacks_canary'
}

type ProbeOverride = ReturnType<typeof rebindFrameEntityId>
export type BaselineProbeBinding =
  | { readonly ok: true; readonly victimId: string; readonly probeReq?: ProbeOverride }
  | { readonly ok: false; readonly reason: 'anchor_missing_id' | 'anchor_unbound_to_target' }

/**
 * Mode-2 baseline binding: the anchored victim id (from the victim's 2xx list read) and the probe request override
 * targeting it. The frame's own target id wins when the victim list carries it (no override); otherwise the target slot
 * is rebound to a listed id ONLY when the list collection is the target's entity kind. An unrelated list's first id
 * never binds the probed object (`anchor_unbound_to_target`: never probe it).
 */
export function bindBaselineProbe(
  frame: CapturedWireFrame,
  listAnchor: CapturedWireFrame,
  victimList: (Pick<SweepRecordedExchange, 'status'> & { readonly responseJson?: unknown }) | null,
  headers: Readonly<Record<string, string>>,
): BaselineProbeBinding {
  const victimIds =
    victimList && is2xxStatus(victimList.status)
      ? extractBaselineObjectIds(victimList.responseJson)
      : []
  if (victimIds.length === 0) return { ok: false, reason: 'anchor_missing_id' }
  const target = restPathTargetSlot(frame)
  if (!target)
    return {
      ok: true,
      victimId: frame.entityIds.find(id => victimIds.includes(id)) ?? victimIds[0]!,
    }
  if (victimIds.includes(target.value)) return { ok: true, victimId: target.value }
  const victimId = victimIds[0]!
  const kindMatches =
    target.kind !== null && inferEntityKindFromPath(listAnchor.pathTemplate) === target.kind
  const probeReq = kindMatches ? rebindFrameEntityId(frame, headers, victimId) : undefined
  return probeReq
    ? { ok: true, victimId, probeReq }
    : { ok: false, reason: 'anchor_unbound_to_target' }
}
