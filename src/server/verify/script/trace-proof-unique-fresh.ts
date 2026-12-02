/**
 * C7-B: fresh per-attempt unique identifiers for compiled `kovo_verify` replays.
 *
 * A trace that created a record on a uniqueness-enforcing create/register/signup/invite route
 * (unique email, username, slug, ...) cannot be replayed verbatim: the exploration run already
 * created that record, so the replayed create answers `400/409 duplicate` and verification
 * short-circuits with `terminal_exchange_not_succeeding`. The compiler instead rebinds each such
 * client-chosen identifier to `<original><ctx.nonce slice>` (emails keep their domain). Every
 * replay attempt gets a fresh host-minted `ctx.nonce`, so attempt 1, attempt 2, and the
 * exploration record never collide, and later hops that reuse the same literal (login after
 * register, lookup by email) reuse the same fresh variable.
 */

/** Last path segments that name a creation collection or a self-service signup/invite action. */
const CREATE_ROUTE_SEG_RE = /^(?:register|registration|signup|sign-up|sign_up|join|enroll|invite|invites|invitations?|users?|accounts?|members?|memberships?|customers?|orgs?|organi[sz]ations?|tenants?|workspaces?|teams?|projects?|groups?)$/i
/** Credential exchange / recovery steps: their identifiers must stay the existing account's. */
const AUTH_ROUTE_SEG_RE = /^(?:login|log-in|log_in|signin|sign-in|sign_in|session|sessions|token|tokens|oauth|callback|authorize|verify|verification|confirm|reset|forgot|password|passwords|otp|mfa|2fa|magic|magic-link|logout)$/i

/** The emitted per-attempt nonce slice variable (hex, lowercase) — safe in emails, usernames, and slugs. */
export const UNIQUE_FRESH_NONCE_VAR = '_kovoUniq'

/**
 * True when a recorded exchange is a SUCCESSFUL record creation whose client-chosen unique
 * identifiers would collide on replay: `POST` with `201`, or a 2xx `POST` whose last
 * non-empty path segment names a creation collection / signup / invite action.
 */
export function isCreateShapedExchange(method: string, pathAndQuery: string, status: number): boolean {
  if ((method || '').trim().toUpperCase() !== 'POST' || !(status >= 200 && status < 300)) return false
  const path = (pathAndQuery || '/').split('?', 1)[0] ?? '/'
  const segs = path.split('/').filter(Boolean)
  if (segs.some(seg => AUTH_ROUTE_SEG_RE.test(seg))) return false
  if (status === 201) return true
  const last = segs[segs.length - 1]
  return last !== undefined && CREATE_ROUTE_SEG_RE.test(last)
}

export interface UniqueFreshVar { value: string; varName: string; ctrlVarName: string }

function freshExpr(value: string, marker: string): string {
  const at = value.lastIndexOf('@')
  if (at > 0 && at < value.length - 1) {
    return `${JSON.stringify(`${value.slice(0, at)}${marker}`)} + ${UNIQUE_FRESH_NONCE_VAR} + ${JSON.stringify(value.slice(at))}`
  }
  return `${JSON.stringify(`${value}${marker}`)} + ${UNIQUE_FRESH_NONCE_VAR}`
}

/** Original literal -> fresh variable registry for one compiled script. */
export class UniqueFreshRegistry {
  private readonly byValue = new Map<string, UniqueFreshVar>()

  get size(): number { return this.byValue.size }

  get(value: string): UniqueFreshVar | undefined { return this.byValue.get(value.trim()) }

  register(value: string): UniqueFreshVar {
    const key = value.trim()
    const hit = this.byValue.get(key)
    if (hit) return hit
    const n = this.byValue.size + 1
    const entry: UniqueFreshVar = { value: key, varName: `uniq_${n}`, ctrlVarName: `uniq_${n}_ctrl` }
    this.byValue.set(key, entry)
    return entry
  }

  /** Script preamble: nonce slice + one fresh value per identifier (the control arm gets its own, distinct value). */
  declarationLines(indent = '  '): string[] {
    if (this.byValue.size === 0) return []
    const lines = [`${indent}const ${UNIQUE_FRESH_NONCE_VAR} = String(ctx.nonce ?? "").slice(0, 8)`]
    for (const entry of this.byValue.values()) {
      lines.push(`${indent}const ${entry.varName} = ${freshExpr(entry.value, '')}`)
      lines.push(`${indent}const ${entry.ctrlVarName} = ${freshExpr(entry.value, 'c')}`)
    }
    return lines
  }

  /** Original literal -> variable map (`ctrl` selects the control-arm values used in control bodies). */
  substitutionMap(ctrl = false): Map<string, string> {
    return new Map([...this.byValue.values()].map(entry => [entry.value, ctrl ? entry.ctrlVarName : entry.varName] as const))
  }
}
