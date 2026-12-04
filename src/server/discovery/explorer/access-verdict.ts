/**
 * C14 Wave 2B: broker redirect-truth access classification + paired-differential role restriction.
 *
 * The scoped browser fulfils every broker-followed redirect at the ORIGINAL URL, so `page.url()` stays on
 * `/admin` even when the server bounced the request to `/login`. Redirect truth lives only in the broker's
 * `redirectPaths` / `finalPathAndQuery`, so access is classified from those (plus the client-side landing
 * URL and the calibrated soft-200 login-shell / soft-404 signals). A broker-followed hop onto a login route
 * is ALWAYS `login_shell`, never `authorized`, whatever the final 2xx body looks like.
 *
 * `role_restricted` is emitted ONLY on a paired differential: on the exact `(origin, key)`, a non-anonymous
 * persona observed `authorized` AND a different persona observed `forbidden | login_shell` (never
 * `authorized`). A missing observation (anonymous budget exhausted, persona never crawled) is not evidence.
 * Recon-only prioritisation signal; never feeds confirmation.
 */
import { detectSessionExpiry } from '../../boundary/auth/persona-auth.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'

export type AccessClass = 'authorized' | 'login_shell' | 'soft404' | 'forbidden' | 'error'

/** The broker exchange fields classification reads (redirect truth + response). */
export type AccessExchange = Pick<BrokerExchangeResult,
  'origin' | 'method' | 'pathAndQuery' | 'status' | 'mediaType' | 'body' | 'respHeaders' | 'reqHeaders' | 'finalPathAndQuery' | 'redirectPaths'>

export interface AccessCalibration {
  /** Calibrated `fingerprintLoginShell` of the target's unauthenticated login document. */
  readonly loginShellFingerprint?: string | null
  /** Calibrated soft-404 / catch-all matcher for this origin (omit for SPA navigations served by a catch-all shell). */
  readonly isSoftNotFound?: (ex: Pick<BrokerExchangeResult, 'status' | 'mediaType' | 'body'>) => boolean
}

export interface AccessObservation {
  readonly origin: string
  /** Path + query the caller asked for (the navigation or call target). */
  readonly requestedPathAndQuery: string
  /** Broker exchange that served the request (redirect truth); absent when the browser reported no exchange. */
  readonly exchange?: AccessExchange | null
  /** Page-level status fallback when no exchange is available. */
  readonly status?: number | null
  /** Client-side landing URL (`page.url()` after settle) — catches router-driven login redirects. */
  readonly finalUrl?: string | null
}

const ANONYMOUS = 'anonymous'
const DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 407, 419, 440])
const NOT_FOUND_STATUSES: ReadonlySet<number> = new Set([404, 410])

/** True when `pathAndQuery` is a login / SSO entry route (shared recognizer from persona-auth). */
function isLoginTarget(origin: string, pathAndQuery: string): boolean {
  return detectSessionExpiry({ status: 302, headers: { location: pathAndQuery }, requestOrigin: origin }).reason === 'login_redirect'
}

function clientLanding(obs: AccessObservation): string[] {
  if (!obs.finalUrl) return []
  try {
    const landed = new URL(obs.finalUrl, obs.origin)
    const requested = new URL(obs.requestedPathAndQuery, obs.origin)
    if (landed.origin === requested.origin && landed.pathname === requested.pathname) return []
    return [`${landed.pathname}${landed.search}`]
  } catch {
    return []
  }
}

/** Every hop the request actually landed on after the requested target (broker truth first, then client router). */
function landingHops(obs: AccessObservation): string[] {
  const ex = obs.exchange
  const hops = [...(ex?.redirectPaths ?? [])]
  if (ex?.finalPathAndQuery && ex.finalPathAndQuery !== ex.pathAndQuery) hops.push(ex.finalPathAndQuery)
  return [...hops, ...clientLanding(obs)]
}

/** Classify one navigation / exchange into its access class from broker redirect truth + calibrated shells. */
export function classifyAccess(obs: AccessObservation, calibration: AccessCalibration = {}): AccessClass {
  const ex = obs.exchange ?? null
  if (!isLoginTarget(obs.origin, obs.requestedPathAndQuery) && landingHops(obs).some(hop => isLoginTarget(obs.origin, hop))) return 'login_shell'
  const status = ex?.status ?? obs.status ?? 0
  if (status <= 0 || status >= 500) return 'error'
  if (NOT_FOUND_STATUSES.has(status)) return 'soft404'
  if (DENIED_STATUSES.has(status)) return 'forbidden'
  if (status >= 300) return 'error'
  if (ex) {
    const signal = detectSessionExpiry({
      status,
      headers: ex.respHeaders,
      body: ex.body,
      requestOrigin: obs.origin,
      request: { method: ex.method, pathAndQuery: obs.requestedPathAndQuery, headers: ex.reqHeaders },
      loginShellFingerprint: calibration.loginShellFingerprint ?? null,
    })
    if (signal.reason === 'spa_login_shell') return 'login_shell'
    if (signal.expired) return 'forbidden'
    if (calibration.isSoftNotFound?.(ex)) return 'soft404'
  }
  return 'authorized'
}

/** Visibility / access key shared with the crawl's persona-union map: `METHOD /discovery/template`. */
export function accessKey(method: string, rawPath: string): string {
  const bare = rawPath.split('?')[0] || '/'
  return `${method.toUpperCase()} ${normalizeRouteTemplate(bare, { preserveColonParams: true, collapseConcreteIds: false })}`
}

/** Per-(origin, key) persona access observations; derives `role_restricted` from paired differentials only. */
export class PairedAccessLedger {
  private readonly byOrigin = new Map<string, Map<string, Map<string, Set<AccessClass>>>>()

  note(origin: string, key: string, persona: string, access: AccessClass): void {
    let keys = this.byOrigin.get(origin)
    if (!keys) { keys = new Map(); this.byOrigin.set(origin, keys) }
    let personas = keys.get(key)
    if (!personas) { personas = new Map(); keys.set(key, personas) }
    let seen = personas.get(persona)
    if (!seen) { seen = new Set(); personas.set(persona, seen) }
    seen.add(access)
  }

  /** Keys on `origin` with a paired proof: a role persona `authorized` + a different persona denied / login-shelled. */
  roleRestrictedKeys(origin: string): Set<string> {
    const out = new Set<string>()
    for (const [key, personas] of this.byOrigin.get(origin) ?? []) {
      if (personas.get(ANONYMOUS)?.has('authorized')) continue
      const granted = [...personas].some(([persona, seen]) => persona !== ANONYMOUS && seen.has('authorized'))
      const denied = [...personas.values()].some(seen => !seen.has('authorized') && (seen.has('forbidden') || seen.has('login_shell')))
      if (granted && denied) out.add(key)
    }
    return out
  }
}

/**
 * Privileged-surface reasons for one persona-union visibility entry. With a paired-proof set (`paired`), the
 * `role_restricted` reason requires a paired differential on `key`; without one (`null`, legacy path) it keeps
 * the persona-union heuristic (role personas only, at least `minPersonas` of them).
 */
export function privilegeReasons(input: {
  readonly key: string
  readonly personas: readonly string[]
  readonly privilegedPath: boolean
  readonly minPersonas: number
  readonly paired: ReadonlySet<string> | null
}): string[] {
  const reasons: string[] = []
  if (input.privilegedPath) reasons.push('privileged_path')
  const roleOnly = input.personas.some(handle => handle !== ANONYMOUS) && !input.personas.includes(ANONYMOUS)
  const restricted = input.paired ? input.paired.has(input.key) : roleOnly && input.personas.length >= input.minPersonas
  if (restricted) reasons.push('role_restricted')
  return reasons
}
