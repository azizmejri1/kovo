/**
 * Request-carried entity-id victim back-setup + per-round fresh-id minting for witness replay (pure, zero transport).
 *
 * A victim create/upsert that names its own entity with a CLIENT-generated id (`PUT /res/<uuid>`, `POST /res` with a
 * body `id`) mints nothing in its response, so the response-minted back-resolution never binds it. This module:
 *   - `normalizeEntityId`: safe `decodeURIComponent` + trim, so a padded / encoded terminal leaf matches its token;
 *   - `requestCarriedIdVictimWrite`: binds a different-tenant 2xx REST upsert that carries the terminal's normalized,
 *     non-attacker, non-tenant id at its own self position (last path segment, or a self-id body key on the parent
 *     collection path), first sighted in that very request, and ONLY when the id is re-mintable (`freshIdLike`);
 *   - `seedRequestCarriedIds`: the replayer's matching half — pre-binds each such id to a fresh per-round id so the
 *     setup, terminal, and readback all address a brand-new victim entity every round.
 * An id that cannot be re-minted (non-UUID shape) or was seen before the write stays fail-closed (`no_victim_setup`).
 */
import { randomUUID } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { UUID_VAL_RE } from './trace-proof-compiler-constants.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import { firstSighting, hasToken, isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

const UPSERT_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH', 'POST'])

const tenantOf = (personas: ReadonlyMap<string, ResolvedPersona>, persona: string): string =>
  personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

const isOk = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

/** Safe single `decodeURIComponent` (malformed escapes keep the raw text) followed by `trim()`. */
export function normalizeEntityId(raw: string): string {
  if (!raw.includes('%')) return raw.trim()
  try {
    return decodeURIComponent(raw).trim()
  } catch (err) {
    if (err instanceof URIError) return raw.trim()
    throw err
  }
}

/** Fresh per-round id of the same shape (UUID keeps its letter case), or `null` when the shape is not re-mintable. */
export function freshIdLike(id: string): string | null {
  if (!UUID_VAL_RE.test(id)) return null
  const next = randomUUID()
  return id === id.toUpperCase() ? next.toUpperCase() : next
}

/** Bare path with every segment normalized (query and trailing slash dropped). */
const normPathSegs = (pathAndQuery: string): string[] =>
  (pathAndQuery.split('?')[0] ?? '').split('/').filter(Boolean).map(normalizeEntityId)

const lastPathIndex = (s: TraceStep): number =>
  s.tpl.tree.leaves.reduce(
    (m, l) => (l.location === 'path' ? Math.max(m, Number(l.path.split('.')[1] ?? -1)) : m),
    -1,
  )

/** Self-position leaf: the write's last path segment, or a body leaf under a self-id key (`id`, `uuid`). */
function isSelfIdLeaf(s: TraceStep, l: SlotNode): boolean {
  if (!isPatchableLeaf(l)) return false
  if (l.location === 'path') return l.path === `path.${lastPathIndex(s)}`
  return l.location === 'body' && baselineIdKeyKind(slotPropertyKey(l.path)) === 'self'
}

/** Normalized, re-mintable ids `s` names at its own self position. */
export function selfRequestIds(s: TraceStep): Set<string> {
  const out = new Set<string>()
  for (const l of s.tpl.tree.leaves) {
    if (l.value == null || !isSelfIdLeaf(s, l)) continue
    const v = normalizeEntityId(String(l.value))
    if (freshIdLike(v) !== null) out.add(v)
  }
  return out
}

const exchangeText = (s: TraceStep): string =>
  `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}\n${s.fact.rawResponseBody ?? ''}`

/**
 * Latest different-tenant 2xx REST upsert (from `earlierLatestFirst`) that client-names the terminal's target id at its
 * self position on the terminal's own path (or parent collection path), with the id first sighted in that request among
 * `priorSteps`; `null` otherwise (same-tenant, attacker-owned, tenant-ref, seen-before, or un-mintable ids).
 */
export function requestCarriedIdVictimWrite(args: {
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminal: TraceStep
  readonly earlierLatestFirst: readonly TraceStep[]
  readonly priorSteps: readonly TraceStep[]
  readonly attackerOwned: () => ReadonlySet<string>
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
}): TraceStep | null {
  const { personas, terminal } = args
  if (terminal.tpl.decoded.transport !== 'rest') return null
  const attackerTenant = tenantOf(personas, terminal.persona)
  if (attackerTenant === '') return null
  const termSegs = normPathSegs(terminal.fact.pathAndQuery)
  const targetId = termSegs.at(-1) ?? ''
  if (freshIdLike(targetId) === null) return null
  const owned = args.attackerOwned()
  const tenants = new Set([...personas.values()].map(p => p.tenantRef?.trim().toLowerCase() ?? ''))
  if (owned.has(targetId) || tenants.has(targetId.toLowerCase())) return null
  const termPath = termSegs.join('/')
  const parentPath = termSegs.slice(0, -1).join('/')
  for (const s of args.earlierLatestFirst) {
    const victimTenant = tenantOf(personas, s.persona)
    if (victimTenant === '' || victimTenant === attackerTenant) continue
    if (s.fact.origin !== terminal.fact.origin || s.tpl.decoded.transport !== 'rest') continue
    if (!UPSERT_METHODS.has(s.fact.method.toUpperCase()) || !isOk(s)) continue
    const hdrVals = new Set(args.tenantHeadersByTenant.get(victimTenant)?.values() ?? [])
    if (hdrVals.has(targetId) || !selfRequestIds(s).has(targetId)) continue
    const path = normPathSegs(s.fact.pathAndQuery).join('/')
    if (path !== termPath && path !== parentPath) continue
    const seenBefore = args.priorSteps.some(
      p => p.fact.seq < s.fact.seq && hasToken(exchangeText(p), targetId),
    )
    if (!seenBefore) return s
  }
  return null
}

/**
 * Pre-bind every re-mintable client-named self id of the victim's recorded prelude writes (first sighted in that write
 * per `log`) to a fresh per-round id; pinned so response learning never re-binds it. Ids already bound are kept.
 */
export function seedRequestCarriedIds(
  ctx: { readonly idMap: Map<string, string>; readonly pinned: Set<string> },
  plan: {
    readonly prelude: readonly TraceStep[]
    readonly hops: readonly TraceStep[]
    readonly victimPersona: string
  },
  log: HostFactLog | undefined,
): void {
  for (const s of plan.prelude) {
    if (plan.hops.includes(s) || s.persona !== plan.victimPersona) continue
    if (s.tpl.decoded.isReadOperation || !UPSERT_METHODS.has(s.fact.method.toUpperCase())) continue
    for (const id of selfRequestIds(s)) {
      if (ctx.idMap.has(id) || firstSighting(log, s, id) !== null) continue
      const fresh = freshIdLike(id)
      if (fresh === null) continue
      ctx.idMap.set(id, fresh)
      ctx.pinned.add(id)
    }
  }
}
