/**
 * Behavioral identity-cookie detection (`IdentityCarrierSet`).
 *
 * Which cookies carry a persona's server-side identity is decided from the cookie *values* across
 * the authenticated personas of one origin — never from the cookie *name*. Cookie names are
 * attacker-/framework-chosen strings (`c_9f2a`, `__Secure-x.0`, `auth_provider_sid`), so a
 * name denylist is whack-a-mole in both directions: it misses opaque session names (missed
 * quarantine → evidence from the wrong actor) and catches auxiliary names (false quarantine).
 *
 * Signals, strongest first (`CookieStrength`):
 *  - 3 `jwt`:    a 3-segment `a.b.c` token;
 *  - 2 `opaque`: Shannon entropy (bits per char × length) >= 48 bits;
 *  - 1 `weak`:   a non-trivial but low-entropy handle (`session_b`);
 *  - 0 `trivial`: a URL / origin / path, a boolean, or a short (<= 8 chars) locale/theme/flag value.
 *
 * A cookie name is NOT an identity carrier when its value is trivial, or when it is identical across
 * every persona that holds it while another cookie, at least as strong, is pairwise distinct across
 * those same personas (that other cookie is what tells the identities apart; the uniform one cannot
 * be). With no such distinct witness, a shared non-trivial value fails closed: those personas ride
 * one server session. An actively attested bearer (`ablateIdentityCookies`) is always a carrier.
 *
 * Raw cookie values are never retained: the ledger keeps a truncated SHA-256 digest plus shape.
 */
import { createHash } from 'node:crypto'

export type CookieStrength = 0 | 1 | 2 | 3

export interface CookieFingerprint {
  readonly digest: string
  readonly strength: CookieStrength
}

export type JarFingerprint = ReadonlyMap<string, CookieFingerprint>

/** Per-origin ledger entry: persona handle → fingerprinted jar (values never stored) + attested bearers. */
export interface OriginCookieLedger {
  readonly jars: Map<string, JarFingerprint>
  readonly attested: Set<string>
}

/** Per-run ledger keyed by origin. */
export type PersonaCookieLedger = Map<string, OriginCookieLedger>

export type AuxiliaryCookieReason = 'trivial_value' | 'uniform_with_distinct_witness'

export interface IdentityCarrierSet {
  /** Cookie names whose values carry (or may carry, fail-closed) per-persona identity. */
  readonly carriers: ReadonlySet<string>
  /** Cookie names proven not to carry identity, with the behavioral reason. */
  readonly auxiliary: ReadonlyMap<string, AuxiliaryCookieReason>
}

export interface PersonaSessionShare {
  /** The other persona presenting the same identity-carrier value. */
  readonly observed: string
  /** The strongest shared identity carrier (name only). */
  readonly cookie: string
}

const MIN_IDENTITY_ENTROPY_BITS = 48
const MAX_TRIVIAL_VALUE_LENGTH = 8
const MAX_COOKIES_PER_JAR = 64
const MAX_PERSONAS_PER_ORIGIN = 64
const MAX_ORIGINS_PER_LEDGER = 256
const MAX_ABLATION_PROBES = 16
const jwtShape = /^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$/
const urlShape = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/)/i
const booleanShape = /^(?:true|false)$/i

function decodeCookieValue(raw: string): string {
  const unquoted = raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw
  try {
    return decodeURIComponent(unquoted)
  } catch {
    return unquoted
  }
}

/** Shannon entropy of `value` in total bits (bits per char × length). */
export function shannonEntropyBits(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let perChar = 0
  for (const count of counts.values()) {
    const p = count / value.length
    perChar -= p * Math.log2(p)
  }
  return perChar * value.length
}

/** Value-shape strength of one cookie value (see module doc). Name-agnostic by construction. */
export function cookieValueStrength(raw: string): CookieStrength {
  const value = decodeCookieValue(raw.trim())
  if (value.length <= MAX_TRIVIAL_VALUE_LENGTH || urlShape.test(value) || booleanShape.test(value)) return 0
  if (jwtShape.test(value)) return 3
  return shannonEntropyBits(value) >= MIN_IDENTITY_ENTROPY_BITS ? 2 : 1
}

/** True when a single cookie value is identity-shaped on its own (high-entropy or JWT). */
export function isBehavioralIdentityCookie(value: string): boolean {
  return cookieValueStrength(value) >= 2
}

/** Fingerprint a raw cookie jar (`a=1; b=2` or name→value map). Raw values are dropped. */
export function fingerprintCookieJar(cookies: ReadonlyMap<string, string> | string): Map<string, CookieFingerprint> {
  const entries = typeof cookies === 'string' ? parseCookiePairs(cookies) : cookies
  const out = new Map<string, CookieFingerprint>()
  for (const [name, value] of entries) {
    if (out.size >= MAX_COOKIES_PER_JAR) break
    out.set(name, { digest: createHash('sha256').update(value).digest('hex').slice(0, 16), strength: cookieValueStrength(value) })
  }
  return out
}

function parseCookiePairs(header: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    out.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim())
  }
  return out
}

/** A persona's cookie jar: raw `a=1; b=2`, raw name→value map, or an already fingerprinted jar. */
export type CookieJarInput = string | ReadonlyMap<string, string> | JarFingerprint

function toJarFingerprint(jar: CookieJarInput): JarFingerprint {
  if (typeof jar === 'string') return fingerprintCookieJar(jar)
  for (const value of jar.values()) if (typeof value === 'string') return fingerprintCookieJar(jar as ReadonlyMap<string, string>)
  return jar as JarFingerprint
}

/**
 * Behavioral classification of one cookie name over the jars of every authenticated persona on an
 * origin. `undefined` means carrier (including the fail-closed "no distinct witness" case).
 */
function auxiliaryReason(
  name: string,
  jars: ReadonlyMap<string, JarFingerprint>,
  attested: ReadonlySet<string>,
): AuxiliaryCookieReason | undefined {
  if (attested.has(name)) return undefined
  const holders: JarFingerprint[] = []
  for (const jar of jars.values()) if (jar.has(name)) holders.push(jar)
  const values = holders.map(jar => jar.get(name)!)
  if (values.every(value => value.strength === 0)) return 'trivial_value'
  if (holders.length < 2 || values.some(value => value.digest !== values[0]!.digest)) return undefined
  const strength = values[0]!.strength
  const witnessNames = new Set<string>()
  for (const jar of holders) for (const other of jar.keys()) if (other !== name) witnessNames.add(other)
  for (const other of witnessNames) {
    const digests = new Set<string>()
    let witness = true
    for (const jar of holders) {
      const fp = jar.get(other)
      if (!fp || fp.strength < strength || digests.has(fp.digest)) { witness = false; break }
      digests.add(fp.digest)
    }
    if (witness) return 'uniform_with_distinct_witness'
  }
  return undefined
}

/**
 * Classify which cookie names carry persona identity on one origin, from the cookie jars of all its
 * authenticated personas (`handle → jar`). Pure; no cookie-name matching of any kind.
 */
export function classifyIdentityCookies(
  personaCookiesByHandle: ReadonlyMap<string, CookieJarInput> | Readonly<Record<string, CookieJarInput>>,
  options: { attested?: Iterable<string> } = {},
): IdentityCarrierSet {
  const source = personaCookiesByHandle instanceof Map ? personaCookiesByHandle : new Map(Object.entries(personaCookiesByHandle))
  const jars = new Map<string, JarFingerprint>()
  for (const [handle, cookies] of source) jars.set(handle, toJarFingerprint(cookies))
  const attested = new Set(options.attested ?? [])
  const carriers = new Set<string>()
  const auxiliary = new Map<string, AuxiliaryCookieReason>()
  for (const jar of jars.values()) {
    for (const name of jar.keys()) {
      if (carriers.has(name) || auxiliary.has(name)) continue
      const reason = auxiliaryReason(name, jars, attested)
      if (reason) auxiliary.set(name, reason)
      else carriers.add(name)
    }
  }
  return { carriers, auxiliary }
}

/**
 * Personas on `origin` that present the same identity-carrier value as `persona` (sharing one server
 * session). The carrier set is re-derived over the registered jars plus this candidate jar.
 */
export function findPersonaSessionShares(
  jars: ReadonlyMap<string, JarFingerprint>,
  persona: string,
  candidate: JarFingerprint,
  attested: ReadonlySet<string> = new Set(),
): PersonaSessionShare[] {
  const view = new Map(jars)
  view.set(persona, candidate)
  const { carriers } = classifyIdentityCookies(view, { attested })
  const shares: PersonaSessionShare[] = []
  for (const [other, jar] of jars) {
    if (other === persona) continue
    let best: { name: string; strength: number } | null = null
    for (const [name, fp] of candidate) {
      if ((fp.strength === 0 && !attested.has(name)) || jar.get(name)?.digest !== fp.digest || !carriers.has(name)) continue
      if (!best || fp.strength > best.strength) best = { name, strength: fp.strength }
    }
    if (best) shares.push({ observed: other, cookie: best.name })
  }
  return shares
}

/**
 * Broker hook: note `persona` presenting `cookies` on `origin`. Returns the personas it shares an
 * identity-carrier session with. A sharing persona is not registered, so the first presenter keeps
 * the session and every later presenter of the same session stays quarantined.
 */
export function notePersonaCookieJar(
  ledger: PersonaCookieLedger,
  input: { origin: string; persona: string; cookies: ReadonlyMap<string, string> },
): PersonaSessionShare[] {
  const entry = ledger.get(input.origin)
  const candidate = fingerprintCookieJar(input.cookies)
  const shares = entry ? findPersonaSessionShares(entry.jars, input.persona, candidate, entry.attested) : []
  if (shares.length > 0) return shares
  const { jars } = entry ?? originLedger(ledger, input.origin)
  jars.delete(input.persona)
  if (jars.size >= MAX_PERSONAS_PER_ORIGIN) jars.delete(jars.keys().next().value!)
  jars.set(input.persona, candidate)
  return []
}

function originLedger(ledger: PersonaCookieLedger, origin: string): OriginCookieLedger {
  let entry = ledger.get(origin)
  if (!entry) {
    if (ledger.size >= MAX_ORIGINS_PER_LEDGER) ledger.delete(ledger.keys().next().value!)
    ledger.set(origin, entry = { jars: new Map(), attested: new Set() })
  }
  return entry
}

/** Record ablation-attested identity bearers for `origin`: they stay carriers even when uniform. */
export function attestIdentityBearers(ledger: PersonaCookieLedger, origin: string, names: Iterable<string>): void {
  const { attested } = originLedger(ledger, origin)
  for (const name of names) if (attested.size < MAX_COOKIES_PER_JAR) attested.add(name)
}

/** Drop every registered jar of `persona` (re-mint / eviction); attestations are origin facts and stay. */
export function forgetPersonaCookieJars(ledger: PersonaCookieLedger, persona: string): void {
  for (const [origin, entry] of ledger) {
    entry.jars.delete(persona)
    if (entry.jars.size === 0 && entry.attested.size === 0) ledger.delete(origin)
  }
}

export interface IdentityAblationResult {
  /** Status with the full jar; ablation is only meaningful from an authenticated (2xx) baseline. */
  readonly baselineStatus: number
  /** Cookie names whose removal alone turned 2xx into 401/403/3xx (attested identity bearers). */
  readonly bearers: readonly string[]
  readonly probes: ReadonlyArray<{ readonly name: string; readonly status: number }>
}

/**
 * Active 1-shot ablation: replay an authenticated probe with each cookie stripped in turn.
 * `2xx → 401/403/3xx` when one cookie is removed attests that cookie as an identity bearer, whatever
 * its name. `probeAuth` receives the `Cookie` header value and returns the HTTP status.
 */
export async function ablateIdentityCookies(input: {
  cookies: ReadonlyMap<string, string> | string
  probeAuth: (cookieHeader: string) => Promise<number>
  maxProbes?: number
}): Promise<IdentityAblationResult> {
  const jar = typeof input.cookies === 'string' ? parseCookiePairs(input.cookies) : new Map(input.cookies)
  const header = (skip?: string) => [...jar].filter(([name]) => name !== skip).map(([name, value]) => `${name}=${value}`).join('; ')
  const baselineStatus = await input.probeAuth(header())
  if (baselineStatus < 200 || baselineStatus > 299) return { baselineStatus, bearers: [], probes: [] }
  const limit = Math.max(0, Math.min(input.maxProbes ?? MAX_ABLATION_PROBES, MAX_ABLATION_PROBES))
  // Strongest-shaped cookies first so the probe cap never starves the likely bearer.
  const order = [...jar].map(([name, value]) => ({ name, strength: cookieValueStrength(value) }))
    .sort((a, b) => b.strength - a.strength).slice(0, limit)
  const probes: Array<{ name: string; status: number }> = []
  for (const { name } of order) probes.push({ name, status: await input.probeAuth(header(name)) })
  const lostAuth = (status: number) => status === 401 || status === 403 || (status >= 300 && status <= 399)
  return { baselineStatus, bearers: probes.filter(probe => lostAuth(probe.status)).map(probe => probe.name), probes }
}
