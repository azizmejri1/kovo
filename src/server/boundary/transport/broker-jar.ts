/**
 * Request-broker cookie jar layer: per-persona session jars, Set-Cookie parsing, CSRF token lookup, scope
 * revocation, and jar-backed persona session re-minting.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { SecondOrderStore } from './canary-broker.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { NamedSecret } from '../../redact.ts'
import { forgetPersonaCookieJars } from '../identity/cookie-ablation.ts'
import { BrokerRecordingBase } from './broker-recording.ts'
import { type BrokerHttpRequest, normalizeRunKey } from './broker-types.ts'
import type { Grant, JarKeyScope } from './broker.ts'

interface JarCookieEntry {
  key: string
  /** Origin that issued the cookie. Host-only cookies are scoped strictly to it. */
  origin: string
  /** RFC-6265 Domain scope (hostname). Equals the issuing hostname when host-only. */
  domain: string
  hostOnly: boolean
  name: string
  value: string
  path: string
  secure: boolean
  httpOnly: boolean
  sameSite: string | null
  expiresAt?: number
  /** Epoch ms of the most recent Set-Cookie write for this jar entry. */
  setAt: number
  /**
   * Q4: True when this cookie entry was explicitly issued by a server `Set-Cookie` response.
   * Paired with `vaultValueAtWrite` and timestamp checks so the very first server-issued
   * rotation supersedes a stale Persona Vault cookie immediately while untouched Vault seed
   * cookies and fresher post-reauth Vault refreshes win cleanly.
   */
  rotatedFromResponse: boolean
  /** Vault cookie value observed on the request that received this `Set-Cookie`, if any. */
  vaultValueAtWrite?: string | undefined
  /** Number of Set-Cookie writes observed for this entry inside the current jar. */
  writeCount: number
}

export interface StoredCsrfToken {
  value: string
  sourceKind: 'cookie' | 'meta' | 'hidden_input' | 'json' | 'header' | 'vault_cookie'
  detectedName?: string
  updatedAt: number
  /** Broker-wide monotonic write stamp (jar writes only); orders same-origin fallbacks without same-ms ties. */
  generation?: number
}

/** Browser-safe projection of a jar cookie, used to mirror non-HttpOnly cookies into Playwright. */
export interface BrowserMirrorCookie {
  name: string
  value: string
  domain: string
  path: string
  secure: boolean
  httpOnly: boolean
  sameSite: 'Strict' | 'Lax' | 'None'
  expires?: number
}

export interface SessionJar {
  jarKey: string
  assignmentKey: string
  runId: string
  assignmentId: string
  role: string
  session: string
  /** Persona that owns every credential in this jar (request-level, never ambient). */
  persona?: string
  scopeRevision: number
  cookies: Map<string, JarCookieEntry>
  csrfTokens: Map<string, StoredCsrfToken>
  /** Active slot-to-secret bindings owned by this jar in `redactedSecretsByRun` for lifecycle-aware release. */
  secretSlots: Map<string, string>
  /** Epoch ms when broker auto-reauth refreshed the owning persona's Vault credential. */
  vaultRefreshedAt?: number
  lastUsedAt: number
}

/**
 * Jar identity: one jar per (worker session, group role, persona, session label).
 *
 * Persona scope is a **request attribute**, never ambient state: `RequestBroker.executeHttp(req)`
 * carries `req.persona` on every call, and the jar it may read or write is derived exclusively from
 * that value. Two personas therefore can never observe each other's Set-Cookie rotations even when
 * a caller passes the same `session` label for both.
 */
function sessionJarKey(
  assignmentKey: string,
  role: string,
  persona: string | undefined,
  session: string | undefined,
): string {
  return `${assignmentKey}\0${role}\0${persona ? `p:${persona}` : 'p:'}\0${session ? `s:${session}` : 's:'}`
}

export interface ResolvedJarKey {
  runId: string
  assignmentId: string
  role: string
  persona: string | undefined
  session: string | undefined
  assignmentKey: string
  jarKey: string
  /** True when the jar is the run-scoped baseline persona jar shared across assignments of one run. */
  runScoped: boolean
}

/** Assignment-key suffix of the run-scoped baseline persona jar. */
export const RUN_SCOPED_PERSONA_JAR = 'persona_base'

/**
 * Optional structural isolation marker: `'isolated'` keeps a baseline persona request on its own
 * assignment-siloed jar (verification / ephemeral clones). Verification group roles
 * (`setup` / `control` / `probe` / `cleanup`) and explicit `session` labels are always isolated.
 */
export interface JarIsolationScope {
  jarIsolation?: 'isolated' | 'run_scoped'
}

/**
 * Single authoritative jar-key resolver shared by HTTP session jars and `sessionCookiesForBrowser()`.
 * Always consults both `req.runId` and `grant?.scopePolicy?.runId` (or `req.scopePolicy?.runId`)
 * so the browser mirror and HTTP transport never disagree.
 *
 * Baseline persona jars (persona set, default group role, no session label, not explicitly isolated) are
 * promoted to the run-scoped key `${runId}\0persona_base`, so CSRF tokens and rotated cookies harvested in
 * one assignment (Phase-0 `threat_model`) stay live for later assignments (`investigation`, `-repl-*`) of
 * the SAME run. Different runs never share a jar.
 */
export function resolveJarKey(
  req: JarKeyScope & JarIsolationScope,
  grant?: Pick<Grant, 'scopePolicy'>,
): ResolvedJarKey {
  const runId = normalizeRunKey(req.runId ?? grant?.scopePolicy?.runId ?? req.scopePolicy?.runId)
  const assignmentId = req.assignmentId ?? 'default'
  const role = req.sessionGroupRole ?? 'default'
  const persona = req.persona ?? req.personaHandle
  const session = req.session
  const runScoped =
    persona !== undefined &&
    role === 'default' &&
    session === undefined &&
    req.jarIsolation !== 'isolated'
  const assignmentKey = runScoped
    ? `${runId}\0${RUN_SCOPED_PERSONA_JAR}`
    : `${runId}\0${assignmentId}`
  const jarKey = sessionJarKey(assignmentKey, role, persona, session)
  return { runId, assignmentId, role, persona, session, assignmentKey, jarKey, runScoped }
}

export function normalizeCookiePath(rawPath: string | undefined, requestPathname: string): string {
  if (rawPath && rawPath.startsWith('/')) {
    return rawPath.length > 1 && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
  }
  const idx = requestPathname.lastIndexOf('/')
  if (idx <= 0) return '/'
  return requestPathname.slice(0, idx)
}

export function cookiePathMatches(requestPath: string, cookiePath: string): boolean {
  if (cookiePath === '/') return true
  if (requestPath === cookiePath) return true
  const prefix = cookiePath.endsWith('/') ? cookiePath : `${cookiePath}/`
  return requestPath.startsWith(prefix)
}

/** RFC-6265 domain-match: host-only cookies require an exact issuing origin; Domain cookies match subdomains. */
export function cookieDomainMatches(entry: JarCookieEntry, url: URL): boolean {
  if (entry.hostOnly) return entry.origin === url.origin
  const host = url.hostname.toLowerCase()
  return host === entry.domain || host.endsWith(`.${entry.domain}`)
}

/** Path prefixes used to key CSRF tokens by `(origin, pathPrefix)` with origin fallback. */
function csrfPathPrefixes(pathname: string): string[] {
  const out: string[] = []
  let cursor = pathname || '/'
  for (;;) {
    out.push(cursor)
    if (cursor === '/' || cursor === '') break
    const idx = cursor.lastIndexOf('/')
    cursor = idx <= 0 ? '/' : cursor.slice(0, idx)
  }
  return out
}

export function parseSetCookieHeaderEntries(
  headers: IncomingHttpHeaders,
  requestUrl: URL,
): Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> {
  const raw = headers['set-cookie']
  if (!raw) return []
  const items = Array.isArray(raw) ? raw : [raw]
  const out: Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> = []
  const now = Date.now()
  for (const cookieStr of items) {
    const parts = cookieStr.split(';')
    const nameVal = parts[0] ?? ''
    const eqIdx = nameVal.indexOf('=')
    if (eqIdx <= 0) continue
    const name = nameVal.slice(0, eqIdx).trim()
    const value = nameVal.slice(eqIdx + 1).trim()
    if (!name || /[\r\n\0;]/.test(name) || /[\r\n\0]/.test(value)) continue

    let pathAttr: string | undefined
    let domainAttr: string | undefined
    let secure = false
    let httpOnly = false
    let sameSite: string | null = null
    let expiresAt: number | undefined
    let deleteCookie = false

    for (const rawAttr of parts.slice(1)) {
      const attr = rawAttr.trim()
      if (!attr) continue
      const attrEq = attr.indexOf('=')
      const k = (attrEq >= 0 ? attr.slice(0, attrEq) : attr).trim().toLowerCase()
      const v = attrEq >= 0 ? attr.slice(attrEq + 1).trim() : ''
      if (k === 'secure') secure = true
      else if (k === 'httponly') httpOnly = true
      else if (k === 'path') pathAttr = v
      else if (k === 'domain') domainAttr = v.replace(/^\.+/, '').toLowerCase()
      else if (k === 'samesite') sameSite = v || null
      else if (k === 'max-age') {
        const secs = Number(v)
        if (Number.isFinite(secs)) {
          if (secs <= 0) deleteCookie = true
          else expiresAt = now + secs * 1000
        }
      } else if (k === 'expires') {
        const parsedTs = Date.parse(v)
        if (Number.isFinite(parsedTs)) {
          if (parsedTs <= now) deleteCookie = true
          else if (expiresAt === undefined) expiresAt = parsedTs
        }
      }
    }

    if (domainAttr) {
      const host = requestUrl.hostname.toLowerCase()
      if (domainAttr !== host && !host.endsWith(`.${domainAttr}`)) {
        // Reject cross-origin Domain attribute
        continue
      }
      // RFC-6265 §5.3 step 5: reject public-suffix / single-label Domain scopes
      // (e.g. Domain=com). `localhost` stays valid for authorized local labs.
      if (!domainAttr.includes('.') && domainAttr !== 'localhost') continue
    }

    const hostOnly = !domainAttr
    const domain = hostOnly ? requestUrl.hostname.toLowerCase() : domainAttr!
    const path = normalizeCookiePath(pathAttr, requestUrl.pathname)
    // Host-only keys stay scoped to the issuing origin (port included); Domain keys are
    // shared across in-scope subdomains (`app.` <-> `api.`) inside the same session jar.
    const scopeKey = hostOnly ? `host:${requestUrl.origin}` : `domain:${domain}`
    const key = `${scopeKey}\0${path}\0${name}`
    out.push({
      action: deleteCookie ? 'delete' : 'set',
      entry: {
        key,
        origin: requestUrl.origin,
        domain,
        hostOnly,
        name,
        value,
        path,
        secure,
        httpOnly,
        sameSite,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        setAt: now,
        rotatedFromResponse: true,
        writeCount: 0,
      },
    })
  }
  return out
}

export function parseCookieHeaderPairs(headerValue: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of headerValue.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    const k = trimmed.slice(0, eq).trim()
    const v = trimmed.slice(eq + 1).trim()
    if (k) out.set(k, v)
  }
  return out
}

export function personaVaultUpdatedAtMs(persona: ResolvedPersona | undefined): number {
  if (!persona) return 0
  return Math.max(
    persona.session?.updatedAt ?? 0,
    persona.sessionMtimeMs ?? 0,
    persona.secretMtimeMs ?? 0,
  )
}

export function jarCookieSupersedesVault(
  entry: JarCookieEntry,
  vaultValue: string,
  vaultUpdatedAtMs: number,
  jarVaultRefreshedAtMs: number,
): boolean {
  if (!entry.rotatedFromResponse) return false
  if (entry.value === vaultValue) return false
  if (entry.vaultValueAtWrite !== vaultValue) return false
  if (jarVaultRefreshedAtMs > 0 && entry.setAt < jarVaultRefreshedAtMs) return false
  if (vaultUpdatedAtMs > 0 && Math.floor(vaultUpdatedAtMs) > entry.setAt) return false
  return true
}

/** Cookie-jar layer of `RequestBroker`. */
export abstract class BrokerJarBase extends BrokerRecordingBase {
  /** Observability: hits on a run-scoped baseline persona jar from an assignment other than its creator. */
  private runScopedJarHitCount = 0

  /** Run-scoped baseline persona jar reuses across assignments (Phase-0 -> Execution handoff). */
  get runScopedJarHits(): number {
    return this.runScopedJarHitCount
  }

  private deleteSessionJar(jarKey: string): void {
    const jar = this.sessionJars.get(jarKey)
    if (!jar) return
    this.releaseAllJarSecrets(jar)
    this.sessionJars.delete(jarKey)
  }

  resolveJarKey(req: JarKeyScope, grant?: Pick<Grant, 'scopePolicy'>): ResolvedJarKey {
    return resolveJarKey(req, grant)
  }

  revokeOrigin(origin: string, scopeRevision?: number, runId?: string) {
    let normalized: string
    try {
      normalized = new URL(origin).origin
    } catch {
      normalized = origin
    }
    if (scopeRevision !== undefined) {
      const key = normalizeRunKey(runId)
      const prev = this.latestScopeRevisionByRun.get(key) ?? 0
      if (scopeRevision > prev) {
        this.latestScopeRevisionByRun.set(key, scopeRevision)
      }
    }
    this.purgeSessionJars(runId, normalized)
  }

  revokeScope(scopeRevision: number): void
  revokeScope(runId: string, scopeRevision: number): void
  revokeScope(runIdOrRevision: string | number, maybeRevision?: number): void {
    if (typeof runIdOrRevision === 'string') {
      const runId = normalizeRunKey(runIdOrRevision)
      const scopeRevision = maybeRevision ?? 0
      const prev = this.latestScopeRevisionByRun.get(runId) ?? 0
      if (scopeRevision > prev) {
        this.latestScopeRevisionByRun.set(runId, scopeRevision)
      }
      for (const [key, jar] of [...this.sessionJars.entries()]) {
        if (jar.runId === runId && jar.scopeRevision < scopeRevision) {
          this.deleteSessionJar(key)
        }
      }
      return
    }
    // Legacy single-arg signature `revokeScope(scopeRevision)`: updates the `'default'` run
    // floor and evicts stale jars without locking out unrelated named runs.
    const scopeRevision = runIdOrRevision
    const prev = this.latestScopeRevisionByRun.get('default') ?? 0
    if (scopeRevision > prev) {
      this.latestScopeRevisionByRun.set('default', scopeRevision)
    }
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.scopeRevision < scopeRevision) {
        this.deleteSessionJar(key)
      }
    }
  }

  purgeSessionJars(runId?: string, origin?: string) {
    const normalizedRunId = runId !== undefined ? normalizeRunKey(runId) : undefined
    if (!normalizedRunId && !origin) {
      for (const jar of this.sessionJars.values()) {
        this.releaseAllJarSecrets(jar)
      }
      this.sessionJars.clear()
      this.ephemeralTokenDigestsByRun.clear()
      return
    }
    if (!origin && normalizedRunId) {
      this.ephemeralTokenDigestsByRun.delete(normalizedRunId)
    } else if (origin) {
      for (const [rKey, tokens] of this.ephemeralTokenDigestsByRun.entries()) {
        if (normalizedRunId && rKey !== normalizedRunId) continue
        for (const [digest, meta] of tokens.entries()) {
          if (meta.origin === origin) tokens.delete(digest)
        }
        if (tokens.size === 0) this.ephemeralTokenDigestsByRun.delete(rKey)
      }
    }
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (normalizedRunId && jar.runId !== normalizedRunId) continue
      if (!origin) {
        this.deleteSessionJar(key)
        continue
      }
      let originHost = ''
      try {
        originHost = new URL(origin).hostname.toLowerCase()
      } catch {
        originHost = ''
      }
      for (const [ck, c] of [...jar.cookies.entries()]) {
        const domainScopedToOrigin =
          !c.hostOnly &&
          originHost !== '' &&
          (c.domain === originHost || originHost.endsWith(`.${c.domain}`))
        if (c.origin === origin || domainScopedToOrigin) {
          this.releaseJarSecretSlot(jar, `cookie:${ck}`)
          jar.cookies.delete(ck)
        }
      }
      for (const tokenKey of [...jar.csrfTokens.keys()]) {
        if (tokenKey.startsWith(`${origin}\0`) || tokenKey === origin) {
          this.releaseJarSecretSlot(jar, `csrf:${tokenKey}`)
          this.releaseJarSecretSlot(jar, `csrf_raw:${tokenKey}`)
          jar.csrfTokens.delete(tokenKey)
        }
      }
    }
  }

  protected getOrCreateSessionJar(req: BrokerHttpRequest, grant: Grant): SessionJar | undefined {
    // Persona scope is per-request: the jar key carries the persona, so a Set-Cookie rotation is
    // scoped strictly back to the persona that received it.
    const resolved = resolveJarKey(req, grant)
    const { runId, assignmentId, role, persona, assignmentKey, jarKey } = resolved
    // A jar exists only for requests that carry or need session state. Creating one eagerly for
    // every persona read would evict the CSRF/setup jars the probe families rely on.
    // A run-scoped baseline persona jar, once created, serves every later assignment of the run (even plain persona
    // reads), so cookies / CSRF tokens harvested earlier stay live. It is created by CSRF-bound requests or by
    // requests that explicitly opt into run-scoped harvesting (`jarIsolation: 'run_scoped'`).
    const existing = this.sessionJars.get(jarKey)
    const createsJar =
      req.session !== undefined ||
      (persona !== undefined &&
        (req.csrfBind !== undefined ||
          (resolved.runScoped && (req as JarIsolationScope).jarIsolation === 'run_scoped')))
    if (!createsJar && !(resolved.runScoped && existing)) return undefined
    const latestForRun = this.latestScopeRevisionByRun.get(runId) ?? 0
    const effectiveRevision = Math.max(latestForRun, req.scopeRevision ?? grant.scopeRevision ?? 0)

    if (existing) {
      if (resolved.runScoped && existing.assignmentId !== assignmentId)
        this.runScopedJarHitCount += 1
      existing.lastUsedAt = Date.now()
      // Refresh LRU order
      this.sessionJars.delete(jarKey)
      this.sessionJars.set(jarKey, existing)
      return existing
    }

    const maxJars = Math.max(1, Math.min(this.options.maxJarsPerAssignment ?? 12, 12))
    const assignmentJars = [...this.sessionJars.values()].filter(
      j => j.assignmentKey === assignmentKey,
    )
    if (assignmentJars.length >= maxJars) {
      assignmentJars.sort((a, b) => a.lastUsedAt - b.lastUsedAt)
      const toEvict = assignmentJars.length - maxJars + 1
      for (let i = 0; i < toEvict; i += 1) {
        const victim = assignmentJars[i]
        if (victim) this.deleteSessionJar(victim.jarKey)
      }
    }

    const cookies = new Map<string, JarCookieEntry>()
    const csrfTokens = new Map<string, StoredCsrfToken>()
    const secretSlots = new Map<string, string>()

    // Only `setup` jars may seed `control` or `probe` via deep-clone on first access;
    // `control` and `probe` remain strictly isolated from each other.
    if (role === 'control' || role === 'probe') {
      const setupKey = resolveJarKey({ ...req, sessionGroupRole: 'setup' }, grant).jarKey
      const setupJar = this.sessionJars.get(setupKey)
      if (setupJar) {
        for (const [k, v] of setupJar.cookies.entries()) cookies.set(k, { ...v })
        for (const [k, v] of setupJar.csrfTokens.entries()) csrfTokens.set(k, { ...v })
        const runRefs = this.redactedSecretRefsByRun.get(normalizeRunKey(runId))
        for (const [slotId, secretVal] of setupJar.secretSlots.entries()) {
          secretSlots.set(slotId, secretVal)
          const ref = runRefs?.get(secretVal)
          if (ref) ref.jarRefs += 1
        }
      }
    }

    const created: SessionJar = {
      jarKey,
      assignmentKey,
      runId,
      assignmentId,
      role,
      session: req.session ?? persona ?? 'default',
      ...(persona ? { persona } : {}),
      scopeRevision: effectiveRevision,
      cookies,
      csrfTokens,
      secretSlots,
      lastUsedAt: Date.now(),
    }
    this.sessionJars.set(jarKey, created)
    return created
  }

  /**
   * Single generation-stamped CSRF jar write (LRU-evicting): redaction-bind the decoded token (and its raw form when it
   * differs) BEFORE storing it, so a redaction-cap overflow fails closed and never leaves an unredacted jar token.
   */
  protected writeJarCsrfToken(
    jar: SessionJar,
    mapKey: string,
    token: Omit<StoredCsrfToken, 'updatedAt' | 'generation'>,
    bindOpts: {
      storage?: SecondOrderStore | undefined
      wasMutating: boolean
      retiredSecrets: NamedSecret[]
      transientSecrets: NamedSecret[]
    },
    rawValue = token.value,
  ): StoredCsrfToken | null {
    const maxTokens = Math.max(1, Math.min(this.options.maxCookiesPerJar ?? 32, 64))
    if (!jar.csrfTokens.delete(mapKey)) {
      // re-inserting an existing key refreshes its LRU slot; otherwise evict oldest
      for (const oldest of jar.csrfTokens.keys()) {
        if (jar.csrfTokens.size < maxTokens) break
        this.releaseJarSecretSlot(jar, `csrf:${oldest}`, bindOpts.retiredSecrets)
        this.releaseJarSecretSlot(jar, `csrf_raw:${oldest}`, bindOpts.retiredSecrets)
        jar.csrfTokens.delete(oldest)
      }
    }
    const label = `csrf:${jar.session}:${token.detectedName ?? 'token'}`
    const bound = this.bindJarSecretSlot(jar, `csrf:${mapKey}`, label, token.value, bindOpts)
    let rawBound = true
    if (rawValue === token.value)
      this.releaseJarSecretSlot(jar, `csrf_raw:${mapKey}`, bindOpts.retiredSecrets)
    else rawBound = this.bindJarSecretSlot(jar, `csrf_raw:${mapKey}`, label, rawValue, bindOpts)
    if (!bound || !rawBound) return null
    const stored: StoredCsrfToken = {
      ...token,
      updatedAt: Date.now(),
      generation: ++this.csrfGeneration,
    }
    jar.csrfTokens.set(mapKey, stored)
    return stored
  }

  /** Look up a CSRF token for a hop: `(origin, pathPrefix)` first, then most-recent origin fallback. */
  protected lookupCsrfToken(jar: SessionJar, url: URL): StoredCsrfToken | undefined {
    for (const prefix of csrfPathPrefixes(url.pathname)) {
      const hit = jar.csrfTokens.get(`${url.origin}\0${prefix}`)
      if (hit) return hit
    }
    let latest: StoredCsrfToken | undefined
    for (const [key, token] of jar.csrfTokens.entries()) {
      if (!key.startsWith(`${url.origin}\0`)) continue
      if (!latest || (token.generation ?? 0) > (latest.generation ?? 0)) latest = token
    }
    return latest
  }

  /** Internal helper for ScopedBrowser: non-HttpOnly jar cookies applicable to `origin` (never logged/serialized). */
  sessionCookiesForBrowser(
    scope: JarKeyScope,
    origin: string,
    grant?: Pick<Grant, 'scopePolicy'>,
  ): BrowserMirrorCookie[] {
    const resolved = resolveJarKey(scope, grant)
    if (!resolved.session && !resolved.persona) return []
    const jar = this.sessionJars.get(resolved.jarKey)
    if (!jar) return []
    let parsed: URL
    try {
      parsed = new URL('/', origin)
    } catch {
      return []
    }
    const now = Date.now()
    const out: BrowserMirrorCookie[] = []
    for (const entry of jar.cookies.values()) {
      if (entry.httpOnly) continue
      if (!cookieDomainMatches(entry, parsed)) continue
      if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
      if (entry.secure && parsed.protocol !== 'https:') continue
      const sameSite = entry.sameSite?.toLowerCase()
      out.push({
        name: entry.name,
        value: entry.value,
        domain: entry.hostOnly ? parsed.hostname : entry.domain,
        path: entry.path,
        secure: entry.secure,
        httpOnly: false,
        sameSite: sameSite === 'strict' ? 'Strict' : sameSite === 'none' ? 'None' : 'Lax',
        ...(entry.expiresAt !== undefined ? { expires: Math.floor(entry.expiresAt / 1000) } : {}),
      })
    }
    return out
  }

  protected clearRefreshedJarCookies(
    jar: SessionJar | undefined,
    refreshedHeaders: Record<string, string> | null,
  ): void {
    if (!jar) return
    jar.vaultRefreshedAt = Date.now()
    if (!refreshedHeaders) return
    const cookieHeader = Object.entries(refreshedHeaders).find(
      ([k]) => k.toLowerCase() === 'cookie',
    )?.[1]
    if (!cookieHeader) return
    const refreshedNames = new Set(parseCookieHeaderPairs(cookieHeader).keys())
    for (const [key, entry] of [...jar.cookies.entries()]) {
      if (refreshedNames.has(entry.name)) {
        this.releaseJarSecretSlot(jar, `cookie:${key}`)
        jar.cookies.delete(key)
      }
    }
  }

  /**
   * R2-08: Invalidate all broker session jars and session-ownership records for `personaHandle`
   * within `runId`, and attempt to re-mint its session via `reauthHandler` when available.
   * Called when a mutating floor-recipe state restore fails or is denied so drifted session
   * state cannot bleed into subsequent probes.
   */
  async invalidateAndRemintPersonaSession(input: {
    personaHandle: string
    runId?: string
    origin?: string
    grant?: Pick<Grant, 'scopePolicy' | 'personas' | 'storage'>
  }): Promise<{ invalidatedJars: number; reminted: boolean }> {
    const runKey = this.resolveScopeRunKey(
      input.runId !== undefined ? { runId: input.runId } : {},
      input.grant as Grant | undefined,
    )
    let invalidatedJars = 0
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.runId !== runKey) continue
      if (jar.persona !== input.personaHandle) continue
      this.deleteSessionJar(key)
      invalidatedJars += 1
    }
    const owners = this.personaSessionOwnersByRun.get(runKey)
    this.isolatedSessions.evictPersona(runKey, input.personaHandle)
    if (owners) {
      forgetPersonaCookieJars(owners, input.personaHandle)
      if (owners.size === 0) this.personaSessionOwnersByRun.delete(runKey)
    }
    let reminted = false
    if (this.reauthHandler) {
      const reauthRunId = input.runId ?? input.grant?.scopePolicy?.runId ?? undefined
      const refreshed = await this.reauthHandler(
        input.personaHandle,
        reauthRunId,
        input.origin,
      ).catch(() => false)
      reminted = refreshed !== false
    }
    return { invalidatedJars, reminted }
  }
}
