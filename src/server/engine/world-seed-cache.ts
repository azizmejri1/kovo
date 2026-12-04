/**
 * C3-S3 — Content-addressed `WorldSeedArtifact` cache (Shift 3, defensive QA world-state reuse).
 *
 * Stage 0.5 world seeding (tenant ids, persona roles, victim entity templates) is expensive (live LLM setup
 * sessions + setup traffic). When the target app's git SHA, persona role set, and origin are unchanged, the
 * resulting NON-SECRET world topology is reusable across runs. This module stores it on disk:
 *
 *   - Key: `sha256(schemaVersion \0 appGitSha \0 sortedUniquePersonaRoles \0 normalizedOrigin)` — content addressed,
 *     so any SHA / role-set / origin change is an automatic miss (no stale world reuse).
 *   - Atomic write: owner-only `<key>.json.<nonce>.tmp` (mode 600) then `rename` into place; readers never observe a
 *     torn file. The cache directory is created owner-only (mode 700).
 *   - Schema version + TTL: an envelope with a different schema version, a key mismatch, a corrupt body, or an
 *     expired TTL is a miss AND is deleted (self-healing).
 *   - Strict secret scrubber: credential-bearing keys (cookie / set-cookie / authorization / auth / token / session /
 *     password / secret / api key / jwt / bearer / csrf / credential ...) are stripped, and credential-shaped values
 *     (bearer strings, JWTs, PEM keys, provider key prefixes) or per-run `kovo_tc_` canaries anywhere in the artifact
 *     reject the write in `strict` mode (the default) or are stripped in `strip` mode. Reads re-scan the on-disk
 *     artifact and treat ANY secret hit as a poisoned entry (miss + delete), so a hand-edited or legacy file can never
 *     smuggle a credential into a run. Canaries are per-run by design: caching one would let a stale Pass-1 binding
 *     bleed into a later run's two-pass replay.
 */
import { createHash, randomBytes } from 'node:crypto'
import { mkdir, open, readFile, readdir, rename, rm, stat } from 'node:fs/promises'
import { join } from 'node:path'

export const WORLD_SEED_CACHE_SCHEMA_VERSION = 1
/** Default freshness window; callers pass a shorter TTL for fast-moving apps. */
const WORLD_SEED_CACHE_DEFAULT_TTL_MS = 24 * 60 * 60 * 1000
/** OOM guard on one cached artifact (bytes), never a work cap. */
const MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
/** Recursion guard for the scrubber (artifacts are shallow topology documents). */
const MAX_SCRUB_DEPTH = 32

export type WorldSeedJson = string | number | boolean | null | WorldSeedJson[] | { [key: string]: WorldSeedJson }

/** Non-secret world topology reused across runs for the same (app SHA, persona roles, origin). */
export interface WorldSeedArtifact {
  readonly appGitSha: string
  readonly origin: string
  readonly personaRoles: readonly string[]
  /** Tenant ids, entity id templates, route templates, role → tenant maps. NEVER credentials or canaries. */
  readonly world: { readonly [key: string]: WorldSeedJson }
}

export interface WorldSeedCacheKeyInput {
  readonly appGitSha: string
  readonly personaRoles: readonly string[]
  readonly origin: string
}

export interface WorldSeedCacheEnvelope {
  readonly schemaVersion: number
  readonly key: string
  readonly createdAtMs: number
  readonly expiresAtMs: number
  readonly artifact: WorldSeedArtifact
}

export type WorldSeedCacheMissReason =
  | 'absent' | 'expired' | 'schema_mismatch' | 'key_mismatch' | 'corrupt' | 'oversize' | 'secret_detected'

export type WorldSeedCacheReadResult =
  | { readonly status: 'hit'; readonly key: string; readonly artifact: WorldSeedArtifact; readonly expiresAtMs: number }
  | { readonly status: 'miss'; readonly key: string; readonly reason: WorldSeedCacheMissReason }

export type WorldSeedScrubMode = 'strict' | 'strip'

export interface WorldSeedCacheWriteOptions {
  readonly ttlMs?: number
  readonly nowMs?: number
  /** `strict` (default) rejects any credential-shaped value / canary; `strip` drops it and records the path. */
  readonly scrubMode?: WorldSeedScrubMode
}

export interface WorldSeedCacheWriteResult {
  readonly key: string
  readonly path: string
  readonly expiresAtMs: number
  /** JSON-pointer-ish paths removed by the scrubber (secret-named keys always; secret values in `strip` mode). */
  readonly strippedPaths: readonly string[]
}

export class WorldSeedSecretError extends Error {
  readonly paths: readonly string[]
  constructor(paths: readonly string[]) {
    super(`world seed artifact rejected: credential-shaped value at ${paths.length} path(s)`)
    this.name = 'WorldSeedSecretError'
    this.paths = paths
  }
}

// ---- key derivation -------------------------------------------------------------------------------------------------

const GIT_SHA_RE = /^[0-9a-f]{7,64}$/
const ROLE_RE = /^[A-Za-z0-9_.:-]{1,64}$/

/** `scheme://host[:port]` lowercase; only http(s); no credentials / path / query in the origin. */
export function normalizeWorldSeedOrigin(origin: string): string {
  const url = new URL(origin)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('world seed origin must be http(s)')
  if (url.username || url.password) throw new Error('world seed origin must not carry credentials')
  return `${url.protocol}//${url.host}`.toLowerCase()
}

function normalizeRoles(roles: readonly string[]): string[] {
  const out = [...new Set(roles.map((r) => r.trim()))].sort()
  if (out.length === 0) throw new Error('world seed persona role set must be non-empty')
  for (const r of out) if (!ROLE_RE.test(r)) throw new Error('world seed persona role has an invalid shape')
  return out
}

export function computeWorldSeedCacheKey(input: WorldSeedCacheKeyInput): string {
  const sha = input.appGitSha.trim().toLowerCase()
  if (!GIT_SHA_RE.test(sha)) throw new Error('world seed appGitSha must be a 7-64 char hex git SHA')
  const material = [`v${WORLD_SEED_CACHE_SCHEMA_VERSION}`, sha, normalizeRoles(input.personaRoles).join(','), normalizeWorldSeedOrigin(input.origin)]
  return createHash('sha256').update(material.join('\0')).digest('hex')
}

// ---- secret scrubber ------------------------------------------------------------------------------------------------

/** Key names compared after lowercasing and dropping `_`, `-`, `.` separators. */
const SECRET_KEY_NAMES: ReadonlySet<string> = new Set([
  'cookie', 'cookies', 'setcookie', 'authorization', 'proxyauthorization', 'auth', 'authtoken', 'token', 'tokens',
  'accesstoken', 'refreshtoken', 'idtoken', 'sessiontoken', 'session', 'sessionid', 'sid', 'jwt', 'bearer', 'password',
  'passwd', 'secret', 'clientsecret', 'apikey', 'xapikey', 'privatekey', 'credential', 'credentials', 'csrf', 'csrftoken',
  'xcsrftoken', 'xsrftoken', 'otp', 'totp', 'mfasecret', 'signature', 'headers',
])
const SECRET_KEY_FRAGMENTS: readonly string[] = ['token', 'secret', 'password', 'cookie', 'apikey', 'credential', 'authorization']
const SECRET_VALUE_RES: readonly RegExp[] = [
  /\bbearer\s+[A-Za-z0-9._~+/-]{8,}/i,
  /\bbasic\s+[A-Za-z0-9+/=]{8,}/i,
  /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\./,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/,
  /\bsk-[A-Za-z0-9_-]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bkovo_(?:tc|rb|canary)_[A-Za-z0-9_-]{8,}/,
  /(?:^|[;\s])(?:session|sid|connect\.sid|__Host-[A-Za-z0-9_-]+|__Secure-[A-Za-z0-9_-]+)=[^;\s]{6,}/,
]

const normKey = (k: string): string => k.toLowerCase().replace(/[_.-]/g, '')
const isWorldSeedSecretKey = (k: string): boolean => {
  const n = normKey(k)
  return SECRET_KEY_NAMES.has(n) || SECRET_KEY_FRAGMENTS.some((f) => n.includes(f))
}
const isWorldSeedSecretValue = (v: string): boolean => SECRET_VALUE_RES.some((re) => re.test(v))

interface ScrubReport { readonly stripped: string[]; readonly secretValues: string[] }

function scrubNode(node: unknown, path: string, depth: number, mode: WorldSeedScrubMode, report: ScrubReport): WorldSeedJson | undefined {
  if (depth > MAX_SCRUB_DEPTH) { report.secretValues.push(`${path}(depth)`); return undefined }
  if (node === null || typeof node === 'boolean') return node
  if (typeof node === 'number') return Number.isFinite(node) ? node : null
  if (typeof node === 'string') {
    if (!isWorldSeedSecretValue(node)) return node
    report.secretValues.push(path)
    if (mode === 'strip') report.stripped.push(path)
    return undefined
  }
  if (Array.isArray(node)) {
    const out: WorldSeedJson[] = []
    node.forEach((item, i) => { const v = scrubNode(item, `${path}/${i}`, depth + 1, mode, report); if (v !== undefined) out.push(v) })
    return out
  }
  if (typeof node === 'object') {
    const out: { [key: string]: WorldSeedJson } = {}
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const childPath = `${path}/${k}`
      if (isWorldSeedSecretKey(k)) { report.stripped.push(childPath); continue }
      const scrubbed = scrubNode(v, childPath, depth + 1, mode, report)
      if (scrubbed !== undefined) out[k] = scrubbed
    }
    return out
  }
  report.stripped.push(path) // functions / symbols / bigint never belong in a cached artifact
  return undefined
}

/**
 * Scrub an artifact. Secret-NAMED keys are always stripped (they never carry topology). Secret-SHAPED values (or
 * canaries) throw `WorldSeedSecretError` in `strict` mode and are stripped in `strip` mode.
 */
function scrubWorldSeedArtifact(
  artifact: WorldSeedArtifact, mode: WorldSeedScrubMode = 'strict',
): { readonly artifact: WorldSeedArtifact; readonly strippedPaths: readonly string[]; readonly secretValuePaths: readonly string[] } {
  const report: ScrubReport = { stripped: [], secretValues: [] }
  const world = scrubNode(artifact.world, '/world', 0, mode, report)
  for (const field of [artifact.appGitSha, artifact.origin, ...artifact.personaRoles]) {
    if (isWorldSeedSecretValue(field)) report.secretValues.push('/identity')
  }
  if (mode === 'strict' && report.secretValues.length > 0) throw new WorldSeedSecretError(report.secretValues)
  return {
    artifact: {
      appGitSha: artifact.appGitSha.trim().toLowerCase(),
      origin: normalizeWorldSeedOrigin(artifact.origin),
      personaRoles: normalizeRoles(artifact.personaRoles),
      world: world !== null && typeof world === 'object' && !Array.isArray(world) ? world : {},
    },
    strippedPaths: report.stripped,
    secretValuePaths: report.secretValues,
  }
}

// ---- disk I/O -------------------------------------------------------------------------------------------------------

const KEY_RE = /^[0-9a-f]{64}$/
const entryPath = (cacheDir: string, key: string): string => {
  if (!KEY_RE.test(key)) throw new Error('world seed cache key must be a sha256 hex digest')
  return join(cacheDir, `${key}.json`)
}

const isErrno = (err: unknown, code: string): boolean =>
  typeof err === 'object' && err !== null && (err as { code?: unknown }).code === code

export async function writeWorldSeedCache(
  cacheDir: string, artifact: WorldSeedArtifact, options: WorldSeedCacheWriteOptions = {},
): Promise<WorldSeedCacheWriteResult> {
  const nowMs = options.nowMs ?? Date.now()
  const ttlMs = options.ttlMs ?? WORLD_SEED_CACHE_DEFAULT_TTL_MS
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error('world seed cache ttlMs must be a positive finite number')
  const scrubbed = scrubWorldSeedArtifact(artifact, options.scrubMode ?? 'strict')
  const key = computeWorldSeedCacheKey(scrubbed.artifact)
  const envelope: WorldSeedCacheEnvelope = {
    schemaVersion: WORLD_SEED_CACHE_SCHEMA_VERSION, key, createdAtMs: nowMs, expiresAtMs: nowMs + ttlMs, artifact: scrubbed.artifact,
  }
  const body = `${JSON.stringify(envelope)}\n`
  if (Buffer.byteLength(body) > MAX_ARTIFACT_BYTES) throw new Error('world seed artifact exceeds the cache size guard')
  await mkdir(cacheDir, { recursive: true, mode: 0o700 })
  const finalPath = entryPath(cacheDir, key)
  const tmpPath = `${finalPath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  const handle = await open(tmpPath, 'wx', 0o600)
  try {
    try {
      await handle.writeFile(body, 'utf8')
      await handle.sync()
    } finally {
      await handle.close()
    }
    await rename(tmpPath, finalPath)
  } catch (err) {
    await rm(tmpPath, { force: true })
    throw err
  }
  return { key, path: finalPath, expiresAtMs: envelope.expiresAtMs, strippedPaths: scrubbed.strippedPaths }
}

function parseEnvelope(raw: string): WorldSeedCacheEnvelope | null {
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { return null }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const e = parsed as Partial<WorldSeedCacheEnvelope>
  const a = e.artifact as Partial<WorldSeedArtifact> | undefined
  const shapeOk = typeof e.schemaVersion === 'number' && typeof e.key === 'string' && typeof e.createdAtMs === 'number'
    && typeof e.expiresAtMs === 'number' && a !== undefined && a !== null && typeof a.appGitSha === 'string'
    && typeof a.origin === 'string' && Array.isArray(a.personaRoles) && a.personaRoles.every((r) => typeof r === 'string')
    && a.world !== null && typeof a.world === 'object' && !Array.isArray(a.world)
  return shapeOk ? (e as WorldSeedCacheEnvelope) : null
}

function classifyEnvelope(env: WorldSeedCacheEnvelope, key: string, nowMs: number): WorldSeedCacheMissReason | null {
  if (env.schemaVersion !== WORLD_SEED_CACHE_SCHEMA_VERSION) return 'schema_mismatch'
  if (env.key !== key) return 'key_mismatch'
  let recomputed: string
  try { recomputed = computeWorldSeedCacheKey(env.artifact) } catch { return 'corrupt' }
  if (recomputed !== key) return 'key_mismatch'
  if (!(env.expiresAtMs > nowMs) || env.createdAtMs > nowMs + 60_000) return 'expired'
  const report: ScrubReport = { stripped: [], secretValues: [] }
  scrubNode(env.artifact.world, '/world', 0, 'strip', report)
  return report.stripped.length > 0 || report.secretValues.length > 0 ? 'secret_detected' : null
}

export async function readWorldSeedCache(
  cacheDir: string, input: WorldSeedCacheKeyInput, options: { readonly nowMs?: number } = {},
): Promise<WorldSeedCacheReadResult> {
  const key = computeWorldSeedCacheKey(input)
  const path = entryPath(cacheDir, key)
  let raw: string
  try {
    const st = await stat(path)
    if (st.size > MAX_ARTIFACT_BYTES) { await rm(path, { force: true }); return { status: 'miss', key, reason: 'oversize' } }
    raw = await readFile(path, 'utf8')
  } catch (err) {
    if (isErrno(err, 'ENOENT')) return { status: 'miss', key, reason: 'absent' }
    throw err
  }
  const env = parseEnvelope(raw)
  const reason = env === null ? 'corrupt' : classifyEnvelope(env, key, options.nowMs ?? Date.now())
  if (reason !== null || env === null) {
    await rm(path, { force: true }) // self-heal: never serve (or keep) a stale / poisoned entry
    return { status: 'miss', key, reason: reason ?? 'corrupt' }
  }
  return { status: 'hit', key, artifact: env.artifact, expiresAtMs: env.expiresAtMs }
}

/**
 * Remove one entry (by key input) or, with `{ all: true }`, every cache entry and orphaned `.tmp` file in `cacheDir`.
 * Returns the number of files removed.
 */
export async function invalidateWorldSeedCache(
  cacheDir: string, target: WorldSeedCacheKeyInput | { readonly all: true },
): Promise<number> {
  if (!('all' in target)) {
    const path = entryPath(cacheDir, computeWorldSeedCacheKey(target))
    try { await rm(path); return 1 } catch (err) { if (isErrno(err, 'ENOENT')) return 0; throw err }
  }
  let names: string[]
  try { names = await readdir(cacheDir) } catch (err) { if (isErrno(err, 'ENOENT')) return 0; throw err }
  const victims = names.filter((n) => /^[0-9a-f]{64}\.json(?:\.\d+\.[0-9a-f]+\.tmp)?$/.test(n))
  await Promise.all(victims.map((n) => rm(join(cacheDir, n), { force: true })))
  return victims.length
}

// ---- Stage 0.5 seeder topology (non-secret SHAPE knowledge only; never instance ids, canaries, or credentials) -----

/** Structural view of a harvested Flash seed (kept structural so this module stays free of seeder imports). */
export interface WorldSeedTopologyInput {
  readonly origins: readonly string[]
  readonly principals: ReadonlyArray<{ readonly id: string; readonly role: string }>
  readonly setupExchanges: ReadonlyArray<{ readonly exchangeId: string; readonly method: string; readonly pathTemplate: string }>
  readonly appTenants: ReadonlyArray<{ readonly principalId: string; readonly field?: string; readonly exchangeId: string }>
  readonly canaryNodes: ReadonlyArray<{ readonly entity: string; readonly createdExchangeId: string; readonly attestExchangeId: string }>
}

/** Bounded hint list (prompt-size guard on cached topology, never a work cap). */
const MAX_TOPOLOGY_HINTS = 16
const HINT_ROUTE_RE = /^(?:GET|POST|PUT|PATCH|DELETE) \/[A-Za-z0-9_.~:@{}/$,;=+-]{0,200}$/
const HINT_LABEL_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/

const sortedOrigins = (origins: readonly string[]): string[] => [...new Set(origins.map(normalizeWorldSeedOrigin))].sort()

/**
 * Reduce a harvested seed to reusable topology: which route + response field carried each persona role's app tenant id,
 * and which create / readback routes produced each attested victim entity. Instance values (tenant ids, entity ids,
 * canaries, credentials) are deliberately dropped: the next run re-mints and re-attests them against its own exchanges.
 */
export function worldSeedTopologyOf(input: WorldSeedTopologyInput): { [key: string]: WorldSeedJson } | null {
  const routeOf = new Map(input.setupExchanges.map(e => [e.exchangeId, `${e.method.toUpperCase()} ${e.pathTemplate}`]))
  const roleOf = new Map(input.principals.map(p => [p.id, p.role]))
  const tenantFields: WorldSeedJson[] = [], entities: WorldSeedJson[] = [], seen = new Set<string>()
  for (const t of input.appTenants) {
    const role = roleOf.get(t.principalId) ?? '', field = t.field ?? '', route = routeOf.get(t.exchangeId) ?? ''
    const sig = `t|${role}|${field}|${route}`
    if (tenantFields.length >= MAX_TOPOLOGY_HINTS || seen.has(sig) || !HINT_LABEL_RE.test(role) || !HINT_LABEL_RE.test(field) || !HINT_ROUTE_RE.test(route)) continue
    seen.add(sig); tenantFields.push({ role, field, route })
  }
  for (const n of input.canaryNodes) {
    const create = routeOf.get(n.createdExchangeId) ?? '', readback = routeOf.get(n.attestExchangeId) ?? ''
    const sig = `e|${n.entity}|${create}|${readback}`
    if (entities.length >= MAX_TOPOLOGY_HINTS || seen.has(sig) || !HINT_LABEL_RE.test(n.entity) || !HINT_ROUTE_RE.test(create) || !HINT_ROUTE_RE.test(readback)) continue
    seen.add(sig); entities.push({ entity: n.entity, create, readback })
  }
  if (tenantFields.length + entities.length === 0) return null
  return { origins: sortedOrigins(input.origins), tenantFields, entities }
}

/**
 * Render cached topology as seeder prompt hints. Fail-closed: a world recorded for a different origin set renders
 * nothing, and every rendered value must re-pass the route / label shape allowlists (a hand-edited cache file can
 * never inject free text into the prompt).
 */
export function renderWorldSeedHints(world: { readonly [key: string]: WorldSeedJson }, origins: readonly string[]): string[] {
  const cachedOrigins = Array.isArray(world.origins) ? world.origins.filter((o): o is string => typeof o === 'string') : []
  if (cachedOrigins.join(' ') !== sortedOrigins(origins).join(' ')) return []
  const rows = (v: WorldSeedJson | undefined): Array<Record<string, WorldSeedJson>> =>
    (Array.isArray(v) ? v : []).filter((r): r is Record<string, WorldSeedJson> => r !== null && typeof r === 'object' && !Array.isArray(r)).slice(0, MAX_TOPOLOGY_HINTS)
  const s = (v: WorldSeedJson | undefined): string => (typeof v === 'string' ? v : '')
  const lines: string[] = []
  for (const r of rows(world.tenantFields)) {
    if (HINT_LABEL_RE.test(s(r.role)) && HINT_LABEL_RE.test(s(r.field)) && HINT_ROUTE_RE.test(s(r.route))) lines.push(`- role ${s(r.role)}: app tenant id in field "${s(r.field)}" of ${s(r.route)}`)
  }
  for (const r of rows(world.entities)) {
    if (HINT_LABEL_RE.test(s(r.entity)) && HINT_ROUTE_RE.test(s(r.create)) && HINT_ROUTE_RE.test(s(r.readback))) lines.push(`- entity ${s(r.entity)}: create via ${s(r.create)}, read back via ${s(r.readback)}`)
  }
  return lines
}
