/**
 * Verify-before-complete guard for swarm workers (`UNVERIFIED_ANOMALY_GUARD`).
 *
 * The worker loop feeds every executed tool call and its structured result here. The guard tracks two host-observed
 * anomaly shapes and the `verify_finding` calls that cover them, keyed by operation shape (`METHOD /path/:id`):
 *
 *   - cross-principal object access: a 2xx on a by-id path that a DIFFERENT persona already got a 2xx on (the
 *     victim exchange first, the attacker exchange last);
 *   - low-privilege role-premise hit: a 2xx on a white-box role-premise operation by a persona whose STRUCTURED declared
 *     role (`GuardPersona`, from the run's principals) satisfies none of the premise's source-declared required roles.
 *     Handles are opaque: a persona is never classified by its id string, and an undeclared persona fails closed (it
 *     satisfies no premise role).
 *
 * On `complete()` the first time any such operation has no covering `verify_finding`, the guard rejects ONCE with the
 * exact exchange ids to verify. Every later `complete()` is allowed, so the nudge can never loop. The guard never
 * decides a finding: the kernel still judges each cited exchange.
 */
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX } from '../run-safety-budgets.ts'
import type { GridPrincipal } from './proxy-grid.ts'

export const UNVERIFIED_ANOMALY_GUARD = 'UNVERIFIED_ANOMALY_GUARD'

/** Role-premise view the guard needs (`BriefingRolePremise`). */
export interface GuardRolePremise {
  readonly operationKey: string
  readonly requiredRoles: readonly string[]
}

/**
 * Structured persona metadata (`GridPrincipal` view). `rank` is the caller-owned privilege order (higher = more
 * privileged; negative / absent = unordered, so only an exact role-label match can satisfy a premise).
 */
export interface GuardPersona {
  readonly id: string
  readonly role: string
  readonly rank?: number
}

/** Structured privilege order of the grid's `privilegeTier`; `service` is unordered (exact role match only). */
const PRIVILEGE_TIER_RANK: Readonly<Record<GridPrincipal['privilegeTier'], number>> = {
  anon: 0,
  low: 1,
  mid: 2,
  high: 3,
  service: -1,
}

/** Run principals -> guard personas (declared `role` + `privilegeTier` order; ids stay opaque). */
export function guardPersonasFromPrincipals(principals: readonly GridPrincipal[]): GuardPersona[] {
  return principals.map(p => ({
    id: p.id,
    role: p.role,
    rank: PRIVILEGE_TIER_RANK[p.privilegeTier] ?? -1,
  }))
}

export interface GuardToolCall {
  readonly tool: string
  readonly [arg: string]: unknown
}

interface SeenExchange {
  readonly exchangeId: string
  readonly persona: string
  readonly opKey: string
  readonly objectKey: string
  readonly ok: boolean
}

interface Anomaly {
  readonly opKey: string
  readonly kind: 'cross_principal' | 'role_premise'
  readonly exchangeIds: readonly string[]
}

export interface UnverifiedAnomalyGuard {
  /** Record one executed (non-host) tool call and its model-visible result string. */
  observe(call: GuardToolCall, result: string): void
  /** `complete()` gate: a structured rejection the first time an anomaly is unverified, else `null`. */
  checkComplete(): string | null
}

const PARAM_PREFIXES: readonly string[] = ['{', ':', '[', '<']
const ID_MARK = ':id'
const SUCCESS_MIN = 200
const SUCCESS_MAX = 299

const str = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.length > 0) : []

function parseObject(text: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(text)
    return v !== null && typeof v === 'object' && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

/** `METHOD /a/:id/b` operation shape: concrete IDs and every template param syntax fold to `:id`. */
export function operationShapeKey(method: string, path: string): string {
  const shaped = normalizePathTemplate(path)
    .split('/')
    .map(seg => (PARAM_PREFIXES.some(p => seg.startsWith(p)) ? ID_MARK : seg))
    .join('/')
  return `${method.trim().toUpperCase()} ${shaped || '/'}`
}

/** Splits a premise key (`POST /x/{id}`, `ANY /x`) into method + shape; `null` for a non-route key (bare symbol). */
function premiseShape(operationKey: string): { method: string; shape: string } | null {
  const t = operationKey.split('#')[0]!.trim()
  const sp = t.indexOf(' ')
  if (sp <= 0 || t[sp + 1] !== '/') return null
  const key = operationShapeKey(t.slice(0, sp), t.slice(sp + 1))
  return { method: key.slice(0, key.indexOf(' ')), shape: key.slice(key.indexOf(' ') + 1) }
}

const isSuccess = (status: unknown): boolean =>
  typeof status === 'number' && status >= SUCCESS_MIN && status <= SUCCESS_MAX

const ordered = (rank: number | undefined): rank is number =>
  typeof rank === 'number' && Number.isFinite(rank) && rank >= 0

/**
 * `persona satisfies required role` over structured metadata only: the declared role label equals it, or the persona's
 * ordered rank is >= the rank of some principal that declares that role. Unknown personas satisfy nothing.
 */
function roleSatisfier(
  personas: readonly GuardPersona[],
): (personaId: string, role: string) => boolean {
  const byId = new Map<string, GuardPersona>()
  const minRankByRole = new Map<string, number>()
  for (const p of personas) {
    const role = p.role.trim().toLowerCase()
    if (!p.id || !role) continue
    byId.set(p.id, { id: p.id, role, ...(ordered(p.rank) ? { rank: p.rank } : {}) })
    if (!ordered(p.rank)) continue
    const prev = minRankByRole.get(role)
    if (prev === undefined || p.rank < prev) minRankByRole.set(role, p.rank)
  }
  return (personaId, role) => {
    const p = byId.get(personaId)
    if (!p) return false
    if (p.role === role) return true
    const need = minRankByRole.get(role)
    return need !== undefined && ordered(p.rank) && p.rank >= need
  }
}

export function createUnverifiedAnomalyGuard(
  premises: readonly GuardRolePremise[],
  personas: readonly GuardPersona[] = [],
): UnverifiedAnomalyGuard {
  const satisfies = roleSatisfier(personas)
  const roleOps = premises
    .map(p => ({
      shape: premiseShape(p.operationKey),
      roles: p.requiredRoles.map(r => r.toLowerCase()),
    }))
    .filter(p => p.shape !== null && p.roles.length > 0)
  const byId = new Map<string, SeenExchange>()
  const firstOkByObject = new Map<string, SeenExchange>()
  const scriptExchanges = new Map<string, string[]>()
  const anomalies = new Map<string, Anomaly>()
  const verified = new Set<string>()
  let nudged = false

  const lowPrivPremiseHit = (ex: SeenExchange): boolean => {
    const sp = ex.opKey.indexOf(' ')
    const [method, shape] = [ex.opKey.slice(0, sp), ex.opKey.slice(sp + 1)]
    return roleOps.some(
      p =>
        p.shape!.shape === shape &&
        (p.shape!.method === method || p.shape!.method === 'ANY') &&
        !p.roles.some(r => satisfies(ex.persona, r)),
    )
  }

  const record = (ex: SeenExchange): void => {
    byId.set(ex.exchangeId, ex)
    if (!ex.ok || !ex.persona) return
    const owner = firstOkByObject.get(ex.objectKey)
    if (!owner) firstOkByObject.set(ex.objectKey, ex)
    const byIdPath = ex.opKey.includes(`/${ID_MARK}`)
    if (owner && owner.persona !== ex.persona && byIdPath && !anomalies.has(ex.opKey))
      anomalies.set(ex.opKey, {
        opKey: ex.opKey,
        kind: 'cross_principal',
        exchangeIds: [owner.exchangeId, ex.exchangeId],
      })
    else if (lowPrivPremiseHit(ex) && !anomalies.has(ex.opKey))
      anomalies.set(ex.opKey, {
        opKey: ex.opKey,
        kind: 'role_premise',
        exchangeIds: [ex.exchangeId],
      })
  }

  const exchange = (
    exchangeId: string | undefined,
    origin: string,
    method: string | undefined,
    path: string | undefined,
    persona: string,
    status: unknown,
  ): void => {
    if (!exchangeId || !method || !path) return
    const objectPath = path.split('?')[0]!.split('#')[0]!
    record({
      exchangeId,
      persona,
      opKey: operationShapeKey(method, objectPath),
      objectKey: `${origin.toLowerCase()} ${objectPath}`,
      ok: isSuccess(status),
    })
  }

  const coverVerify = (call: GuardToolCall, out: Record<string, unknown> | null): void => {
    const ids = [...strings(call.exchangeIds), ...strings(out?.exchangeIds)]
    const terminal = str(call.terminalExchangeId)
    if (terminal) ids.push(terminal)
    const script = str(call.scriptRunId)
    if (script) ids.push(...(scriptExchanges.get(script) ?? []))
    for (const id of ids) {
      const ex = byId.get(id)
      if (ex) verified.add(ex.opKey)
    }
    const method = str(out?.method)
    const path = str(out?.path)
    if (method && path) verified.add(operationShapeKey(method, path))
  }

  return {
    observe(call, result) {
      const out = parseObject(result)
      if (call.tool === 'verify_finding') return coverVerify(call, out)
      if (!out) return
      if (call.tool === 'http_send' && out.wireSent === true) {
        const id = str(out.exchangeId) ?? str(out.hostExchangeId)
        exchange(
          id,
          str(call.origin) ?? '',
          str(call.method) ?? 'GET',
          str(call.path),
          str(call.principalId) ?? '',
          out.status,
        )
        return
      }
      if (call.tool !== 'run_sandbox_script' || !Array.isArray(out.exchanges)) return
      const ids: string[] = []
      for (const raw of out.exchanges as unknown[]) {
        if (raw === null || typeof raw !== 'object') continue
        const e = raw as Record<string, unknown>
        const id = str(e.hostExchangeId)
        if (id) ids.push(id)
        exchange(
          id,
          str(e.origin) ?? '',
          str(e.method),
          str(e.path),
          str(e.persona) ?? '',
          e.status,
        )
      }
      const scriptRunId = str(out.scriptRunId)
      if (scriptRunId) scriptExchanges.set(scriptRunId, ids)
    },
    checkComplete() {
      if (nudged) return null
      const open = [...anomalies.values()].filter(a => !verified.has(a.opKey))
      if (open.length === 0) return null
      nudged = true
      const shown = open.slice(0, SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX)
      return JSON.stringify({
        ok: false,
        error: UNVERIFIED_ANOMALY_GUARD,
        detail:
          `complete() rejected once: ${open.length} observed anomaly operation(s) have no verify_finding verdict. ` +
          'Call verify_finding with each exchangeIds list (victim setup first, attacker probe last), then complete().',
        verify: shown.map(a => ({ operation: a.opKey, kind: a.kind, exchangeIds: a.exchangeIds })),
        ...(open.length > shown.length ? { more: open.length - shown.length } : {}),
      })
    },
  }
}
