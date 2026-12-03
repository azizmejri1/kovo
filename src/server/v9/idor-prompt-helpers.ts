/**
 * V9 2-Persona Cross-Account IDOR Prompting, Branch Nudge & Control-Hint Helpers (Audit #8 D3 & D4).
 *
 * Pure, deterministic helpers shared across `prompt-views.ts`, `option7-coordinator.ts`, and
 * `option7-tools.ts`. Zero kernel imports, zero dynamic `RegExp`, zero prose regexes.
 */
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import { isCrossTenantOwnerPair, resolveSingleTenantOwner, type CrossTenantOwnerCandidate } from '../verify/script/agent-script-proof.ts'
import { personaAllowsOrigin } from './broker-policy.ts'
import type { GridPrincipal } from './proxy-grid.ts'

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READONLY_TOKENS: ReadonlySet<string> = new Set([
  'viewer', 'readonly', 'guest', 'observer', 'outsider', 'unauthenticated', 'public', 'anonymous', 'anon', 'limited',
])

function isAnonId(id: string): boolean {
  const lower = id.trim().toLowerCase()
  return lower === '' || lower === 'anon' || lower === 'anonymous'
}

function baseAccountOf(id: string): string {
  const lower = id.trim().toLowerCase()
  return isAnonId(lower) ? '' : (lower.split('__')[0] ?? '')
}

function splitTokens(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of raw.toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) cur += ch
    else if (cur.length > 0) { out.push(cur); cur = '' }
  }
  if (cur.length > 0) out.push(cur)
  return out
}

function isReadOnlyPersona(p: GridPrincipal): boolean {
  return splitTokens(p.role).some(t => READONLY_TOKENS.has(t)) || splitTokens(p.id).some(t => READONLY_TOKENS.has(t))
}

function toOwnerCandidate(p: GridPrincipal): CrossTenantOwnerCandidate {
  return { handle: p.id, role: p.role, tenant: p.tenantId, multiTenant: p.multiTenant, authState: p.authState }
}

function isEligibleNonElevatedNamedPersona(p: GridPrincipal): boolean {
  if (isAnonId(p.id)) return false
  if (p.privilegeTier === 'anon' || p.privilegeTier === 'high' || p.privilegeTier === 'service') return false
  if (p.authState === 'revoked' || p.multiTenant) return false
  if (Array.isArray(p.originAllowlist) && p.originAllowlist.length === 0) return false
  const cls = classifyPersonaMetadata({ handle: p.id, role: p.role })
  return !cls.elevated && !cls.revokedStale && !cls.multiTenant
}

function isEligibleCrossTenantOwnerPersona(p: GridPrincipal): boolean {
  if (isAnonId(p.id) || p.privilegeTier === 'anon' || p.privilegeTier === 'service') return false
  if (p.authState === 'revoked' || p.multiTenant) return false
  if (Array.isArray(p.originAllowlist) && p.originAllowlist.length === 0) return false
  return resolveSingleTenantOwner(toOwnerCandidate(p)).eligible
}

function isValidIdorPair(a: GridPrincipal, b: GridPrincipal): boolean {
  const acctA = baseAccountOf(a.id), acctB = baseAccountOf(b.id)
  if (!acctA || !acctB || acctA === acctB) return false
  if (isEligibleNonElevatedNamedPersona(a) && isEligibleNonElevatedNamedPersona(b)) return true
  return isCrossTenantOwnerPair(toOwnerCandidate(a), toOwnerCandidate(b))
}

function selectEligibleIdorPersonas(
  principals: readonly GridPrincipal[],
  allowedPrincipalIds?: readonly string[],
): GridPrincipal[] {
  const allowSet = allowedPrincipalIds && allowedPrincipalIds.length > 0 ? new Set(allowedPrincipalIds) : null
  const candidates: GridPrincipal[] = []
  const seenIds = new Set<string>()
  for (const p of principals) {
    if (allowSet && !allowSet.has(p.id)) continue
    candidates.push(p)
    seenIds.add(p.id)
  }
  if (allowSet) {
    for (const id of allowSet) {
      if (seenIds.has(id) || isAnonId(id)) continue
      candidates.push({
        id, tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false,
      })
      seenIds.add(id)
    }
  }
  const nonElevated: GridPrincipal[] = []
  const crossOwners: GridPrincipal[] = []
  const seenAccounts = new Set<string>()
  for (const p of candidates) {
    const isNonElev = isEligibleNonElevatedNamedPersona(p)
    const isCrossOwner = !isNonElev && isEligibleCrossTenantOwnerPersona(p)
    if (!isNonElev && !isCrossOwner) continue
    const acct = baseAccountOf(p.id)
    if (!acct || seenAccounts.has(acct)) continue
    seenAccounts.add(acct)
    if (isNonElev) nonElevated.push(p)
    else crossOwners.push(p)
  }
  // Prefer write-capable non-elevated personas first, then read-only non-elevated, then single-tenant cross-tenant owners.
  const writeCapable = nonElevated.filter(p => !isReadOnlyPersona(p))
  const readOnly = nonElevated.filter(p => isReadOnlyPersona(p))
  return [...writeCapable, ...readOnly, ...crossOwners]
}

function normalizeOrigin(raw: unknown): string {
  if (typeof raw !== 'string') return ''
  const t = raw.trim()
  if (!t) return ''
  try { return new URL(t).origin.toLowerCase() } catch { return t.toLowerCase().replace(/\/+$/, '') }
}

function parseUrlOriginAndPath(raw: unknown): { origin: string; path: string } {
  if (typeof raw !== 'string') return { origin: '', path: '' }
  try {
    const u = new URL(raw.trim())
    return { origin: u.origin.toLowerCase(), path: `${u.pathname}${u.search}` || '/' }
  } catch {
    return { origin: '', path: '' }
  }
}

/**
 * Audit #8 D4: render a concise Cross-Account IDOR recipe when >= 2 distinct non-elevated named
 * personas share at least one live origin (or exist when `liveOrigins` is unspecified).
 */
export function renderCrossAccountIdorRecipe(
  principals: readonly GridPrincipal[],
  liveOrigins?: readonly string[],
): string | undefined {
  const eligible = selectEligibleIdorPersonas(principals)
  if (eligible.length < 2) return undefined
  const normOrigins = (liveOrigins ?? []).map(normalizeOrigin).filter(Boolean)
  let pair: readonly [GridPrincipal, GridPrincipal] | undefined
  for (let i = 0; i < eligible.length && !pair; i += 1) {
    for (let j = i + 1; j < eligible.length; j += 1) {
      const a = eligible[i]!, b = eligible[j]!
      if (!isValidIdorPair(a, b)) continue
      if (normOrigins.length === 0 || normOrigins.some(o => personaAllowsOrigin(a.originAllowlist, o) && personaAllowsOrigin(b.originAllowlist, o))) {
        pair = [a, b]
        break
      }
    }
  }
  if (!pair) return undefined
  const [a, b] = pair
  return `Cross-Account IDOR pair ('${a.id}' -> '${b.id}'): create/own a private resource as '${a.id}' (POST/PUT), record the returned ID, then try reading/modifying/deleting that exact ID as '${b.id}' (and verify 'anon' returns 401/403 on the same route) — call verify_chain on the 2xx response from '${b.id}' (and vice-versa).`
}

export interface BranchSecondPersonaTracker {
  observe(
    action: {
      readonly tool: string
      readonly principalId?: string
      readonly origin?: string
      readonly url?: string
      readonly method?: string
      readonly path?: string
    },
    summary: string,
    turn?: number,
  ): void
  consumeNudge(currentTurn?: number): string | undefined
}

interface ObservedMutation2xx {
  readonly origin: string
  readonly principalId: string
  readonly accountKey: string
  readonly method: string
  readonly path: string
  readonly turn: number
  readonly exchangeId?: string
}

/**
 * Audit #8 D4: per-branch tracker that emits a single 1-line nudge once persona A completes >= 1
 * 2xx mutation on an origin with >= 2 eligible non-elevated named personas while persona B still
 * has 0 wire requests in this branch (giving the worker 1 natural follow-up turn when `turn` is supplied).
 */
export function createBranchSecondPersonaTracker(input: {
  readonly principals: readonly GridPrincipal[]
  readonly allowedPrincipalIds?: readonly string[]
}): BranchSecondPersonaTracker {
  const eligible = selectEligibleIdorPersonas(input.principals, input.allowedPrincipalIds)
  const eligibleAccounts = new Set(eligible.map(p => baseAccountOf(p.id)))
  const sentAccounts = new Set<string>()
  const mutations2xx: ObservedMutation2xx[] = []
  let nudged = false

  return {
    observe(action, summary, turn = 0): void {
      if (eligible.length < 2 || (action.tool !== 'http_send' && action.tool !== 'race_burst')) return
      let out: Record<string, unknown>
      try {
        const parsed: unknown = JSON.parse(summary)
        if (!parsed || typeof parsed !== 'object') return
        out = parsed as Record<string, unknown>
      } catch {
        return
      }
      if (out.wireSent !== true) return
      const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
      const accountKey = baseAccountOf(principalId)
      if (!accountKey) return
      sentAccounts.add(accountKey)
      if (!eligibleAccounts.has(accountKey)) return

      const isRace = action.tool === 'race_burst'
      const target = isRace
        ? parseUrlOriginAndPath(action.url)
        : { origin: normalizeOrigin(action.origin), path: typeof action.path === 'string' && action.path.trim() ? action.path.trim() : '/' }
      if (!target.origin) return
      const method = (typeof action.method === 'string' ? action.method : (isRace ? 'POST' : 'GET')).trim().toUpperCase()
      const status = typeof out.status === 'number' && Number.isFinite(out.status) ? out.status : 0
      const ok2xx = isRace
        ? (typeof out.successCount === 'number' && Number.isFinite(out.successCount) && out.successCount > 0)
        : (status >= 200 && status < 300)
      if (!MUTATING_METHODS.has(method) || !ok2xx) return
      const exchangeId = typeof out.exchangeId === 'string'
        ? out.exchangeId
        : (Array.isArray(out.exchangeIds) && typeof out.exchangeIds[0] === 'string' ? out.exchangeIds[0] : undefined)
      mutations2xx.push({ origin: target.origin, principalId, accountKey, method, path: target.path, turn, ...(exchangeId ? { exchangeId } : {}) })
      if (mutations2xx.length > 16) mutations2xx.splice(0, mutations2xx.length - 16)
    },

    consumeNudge(currentTurn?: number): string | undefined {
      if (nudged || eligible.length < 2 || mutations2xx.length === 0) return undefined
      for (let i = mutations2xx.length - 1; i >= 0; i -= 1) {
        const m = mutations2xx[i]!
        if (currentTurn !== undefined && currentTurn <= m.turn) continue
        const onOrigin = eligible.filter(p => personaAllowsOrigin(p.originAllowlist, m.origin))
        if (onOrigin.length < 2) continue
        const actor = onOrigin.find(p => baseAccountOf(p.id) === m.accountKey)
        if (!actor) continue
        const unusedPeer = onOrigin.find(p => {
          const peerAcct = baseAccountOf(p.id)
          return peerAcct !== m.accountKey && !sentAccounts.has(peerAcct) && isValidIdorPair(actor, p)
        })
        if (!unusedPeer) continue
        nudged = true
        return `Cross-account nudge: '${m.principalId}' completed a 2xx mutation (${m.method} ${m.path}${m.exchangeId ? `, ${m.exchangeId}` : ''}) on ${m.origin} while '${unusedPeer.id}' has 0 requests in this branch — test cross-account access to resources created by '${m.principalId}' as '${unusedPeer.id}' (and verify 'anon' gets 401/403) then call verify_chain on any 2xx.`
      }
      return undefined
    },
  }
}

/**
 * Audit #8 D3: aligned recovery hint for missing clean denied control matching `causal-autocompiler.ts`
 * `pairControl` (accepts clean `anon` OR same-`principalId` 401/403/404 control before the terminal).
 */
export function buildMissingDeniedControlHint(): string {
  return "Next step: record a clean denied control (401/403/404) on the same route BEFORE calling verify_chain — as 'anon' OR as the SAME principalId on a forbidden/nonexistent sibling resource — then re-run verify_chain."
}
