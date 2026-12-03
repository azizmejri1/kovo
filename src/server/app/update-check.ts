/**
 * Passive, privacy-preserving "is a newer Kovo release available?" check.
 *
 * Security/privacy contract:
 *   - One unauthenticated public `GET https://api.github.com/repos/kovo-sh/kovo/releases/latest`
 *     (`Accept: application/vnd.github+json`, `User-Agent: kovo`). No tokens, cookies, telemetry,
 *     install ids, workspace data, or version headers are sent.
 *   - Strict 3s abort timeout, bounded response body, results cached in memory for 6h (failures for
 *     30m) and in-flight requests deduplicated, so the UI never hammers GitHub or stalls a page load.
 *   - Never self-updates. The UI only shows copyable host-side commands (`npx @kovo-sh/cli@latest
 *     upgrade` / `docker compose up -d --pull always`).
 *   - Dialed only through the canonical `EgressGateway` (`egressFetch`): public-address-only DNS
 *     pinning, no redirects, bounded body + timeout. No raw `fetch` outside the gateway.
 *   - Opt-out: `KOVO_DISABLE_UPDATE_CHECK=1` or `KOVO_OFFLINE=1`. Disabled under tests
 *     (`NODE_ENV=test`, `node --test` child or `--test-isolation=none` batch) unless a `fetchImpl`
 *     is injected.
 *   - Release-notes URLs are derived from the validated semver tag, never taken from the network.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { egressFetch } from '../boundary/egress/gateway.ts'

export const UPDATE_CHECK_URL = 'https://api.github.com/repos/kovo-sh/kovo/releases/latest'
export const RELEASES_BASE_URL = 'https://github.com/kovo-sh/kovo/releases'
export const TTL_MS = 6 * 60 * 60 * 1000
export const FAILURE_TTL_MS = 30 * 60 * 1000
export const DEFAULT_TIMEOUT_MS = 3000
const MAX_RESPONSE_BYTES = 512 * 1024
const MAX_SUMMARY_CHARS = 280

export interface KovoUpdateStatus {
  /** Running Kovo version without the `v` prefix (e.g. `0.0.6`), or null when unknown (dev builds). */
  currentVersion: string | null
  /** Latest published (non-prerelease) version without the `v` prefix, or null when unknown. */
  latestVersion: string | null
  updateAvailable: boolean
  /** `https://github.com/kovo-sh/kovo/releases/tag/v<latest>` (derived locally, never from the response). */
  releaseUrl: string | null
  /** Plain-text excerpt of the release notes (markdown stripped, <= 280 chars). */
  releaseSummary: string | null
  publishedAt: string | null
  /** True when the check is opted out (env) or not applicable (tests). */
  disabled?: boolean
  /** Short, non-sensitive reason the last check failed (offline, http_403, timeout, ...). */
  error?: string
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>

export interface CheckForKovoUpdateOptions {
  /** Injectable fetch (tests). Passing one also enables the check under `NODE_ENV=test`. */
  fetchImpl?: FetchLike
  env?: NodeJS.ProcessEnv
  now?: () => number
  /** Override the running version (defaults to `getCurrentKovoVersion(env)`). */
  currentVersion?: string | null
  timeoutMs?: number
  /** Ignore the cache and refetch (still deduplicated with an in-flight request). */
  force?: boolean
  /** Cache store (defaults to the process-wide store; tests pass a fresh one). */
  store?: UpdateCheckStore
}

// --- Semver ---------------------------------------------------------------------------------------

interface ParsedSemver {
  major: number
  minor: number
  patch: number
  prerelease: Array<string | number>
}

const SEMVER_RE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/

export function parseSemver(raw: unknown): ParsedSemver | null {
  if (typeof raw !== 'string') return null
  const m = SEMVER_RE.exec(raw.trim())
  if (!m) return null
  const prerelease = m[4] ? m[4].split('.').map(id => (/^\d+$/.test(id) ? Number(id) : id)) : []
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), prerelease }
}

/** Normalize to `X.Y.Z[-pre]` (no `v`, no build metadata), or null when not valid semver. */
export function normalizeSemver(raw: unknown): string | null {
  const parsed = parseSemver(raw)
  if (!parsed) return null
  const core = `${parsed.major}.${parsed.minor}.${parsed.patch}`
  return parsed.prerelease.length ? `${core}-${parsed.prerelease.join('.')}` : core
}

/**
 * SemVer 2.0 precedence: -1 when a < b, 0 when equal, 1 when a > b; null when either side is not
 * valid semver. A leading `v` is ignored; prereleases sort before their release (`0.0.7-rc.1 < 0.0.7`).
 */
export function compareSemver(a: unknown, b: unknown): -1 | 0 | 1 | null {
  const x = parseSemver(a)
  const y = parseSemver(b)
  if (!x || !y) return null
  for (const key of ['major', 'minor', 'patch'] as const) {
    if (x[key] !== y[key]) return x[key] > y[key] ? 1 : -1
  }
  if (!x.prerelease.length || !y.prerelease.length) {
    if (x.prerelease.length === y.prerelease.length) return 0
    return x.prerelease.length ? -1 : 1
  }
  const len = Math.max(x.prerelease.length, y.prerelease.length)
  for (let i = 0; i < len; i += 1) {
    const p = x.prerelease[i]
    const q = y.prerelease[i]
    if (p === undefined) return -1
    if (q === undefined) return 1
    if (p === q) continue
    if (typeof p === 'number' && typeof q === 'number') return p > q ? 1 : -1
    if (typeof p === 'number') return -1
    if (typeof q === 'number') return 1
    return p > q ? 1 : -1
  }
  return 0
}

// --- Current version ------------------------------------------------------------------------------

const WORKER_IMAGE_RE = /^ghcr\.io\/kovo-sh\/kovo-worker:(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/

function usableVersion(raw: unknown): string | null {
  const v = normalizeSemver(raw)
  // `0.0.0` / `0.0.0-dev` are placeholder dev stamps, never a release we can compare against.
  if (!v || /^0\.0\.0(?:-|$)/.test(v)) return null
  return v
}

function readPackageVersion(file: string): string | null {
  try {
    const pkg = JSON.parse(readFileSync(file, 'utf8')) as { version?: unknown }
    return usableVersion(pkg.version)
  } catch {
    return null
  }
}

/**
 * Resolve the running Kovo version: `KOVO_VERSION` > the release tag pinned in `KOVO_WORKER_IMAGE`
 * (the CLI pins `ghcr.io/kovo-sh/kovo-worker:vX.Y.Z`) > `packages/cli/package.json` > root
 * `package.json`. Returns null on dev builds / when nothing is a valid release version.
 */
export function getCurrentKovoVersion(env: NodeJS.ProcessEnv = process.env): string | null {
  const fromEnv = usableVersion(env.KOVO_VERSION)
  if (fromEnv) return fromEnv
  const worker = WORKER_IMAGE_RE.exec(String(env.KOVO_WORKER_IMAGE ?? '').trim())
  const fromWorker = worker ? usableVersion(worker[1]) : null
  if (fromWorker) return fromWorker
  const root = env.KOVO_APP_ROOT || process.cwd()
  return readPackageVersion(join(root, 'packages', 'cli', 'package.json')) ?? readPackageVersion(join(root, 'package.json'))
}

// --- Release notes --------------------------------------------------------------------------------

/** Plain-text excerpt of a GitHub release body: markdown/HTML noise stripped, <= 280 chars. */
export function extractReleaseSummary(body: unknown, maxChars = MAX_SUMMARY_CHARS): string | null {
  if (typeof body !== 'string' || !body.trim()) return null
  const text = body
    .replace(/\r\n?/g, '\n')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/```[\s\S]*?(?:```|$)/g, '')
    .replace(/<[^>\n]*>/g, '')
  const lines: string[] = []
  for (const rawLine of text.split('\n')) {
    let line = rawLine.trim()
    if (!line) continue
    if (/^#{1,6}\s/.test(line)) continue // headings ("## What's Changed") are noise in a 1-line excerpt
    if (/^(?:[-*_]\s*){3,}$/.test(line)) continue // horizontal rules
    if (/^\|/.test(line)) continue // tables
    if (/^\*\*Full Changelog\*\*/i.test(line)) continue
    line = line
      .replace(/^>\s*/, '')
      .replace(/^(?:[-*+]|\d+[.)])\s+/, '')
      .replace(/^\[[ xX]\]\s+/, '')
      .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/`([^`]*)`/g, '$1')
      .replace(/(\*\*|__)(.+?)\1/g, '$2')
      .replace(/(^|[\s(])[*_]([^*_\s][^*_]*?)[*_](?=$|[\s).,;:!?])/g, '$1$2')
      .replace(/~~(.+?)~~/g, '$1')
      .replace(/https?:\/\/\S+/g, '')
      .replace(/\s+/g, ' ')
      .trim()
    if (line && /[A-Za-z0-9]/.test(line)) lines.push(line)
  }
  if (!lines.length) return null
  const joined = lines.map(l => (/[.!?:;]$/.test(l) ? l : `${l}.`)).join(' ')
  if (joined.length <= maxChars) return joined
  const cut = joined.slice(0, maxChars - 1)
  const lastSpace = cut.lastIndexOf(' ')
  return `${(lastSpace > maxChars * 0.6 ? cut.slice(0, lastSpace) : cut).replace(/[\s.,;:]+$/, '')}…`
}

// --- Cached check ---------------------------------------------------------------------------------

interface LatestRelease {
  latestVersion: string | null
  releaseUrl: string | null
  releaseSummary: string | null
  publishedAt: string | null
  error?: string
}

interface CacheEntry {
  release: LatestRelease
  expiresAt: number
}

/** In-memory cache + in-flight dedupe slot. The server uses one process-wide store. */
export interface UpdateCheckStore {
  entry: CacheEntry | null
  inflight: Promise<LatestRelease> | null
}

export function createUpdateCheckStore(): UpdateCheckStore {
  return { entry: null, inflight: null }
}

const processStore = createUpdateCheckStore()

/**
 * True under any Node test runner shape: `NODE_ENV=test`, a process-isolated `node --test` child
 * (`NODE_TEST_CONTEXT`), or a shared `--test-isolation=none` batch (`scripts/run-fast-tests.sh`),
 * which sets neither env var but always carries `--test` in this process's `execArgv`.
 */
function isTestEnv(env: NodeJS.ProcessEnv, execArgv: readonly string[] = process.execArgv): boolean {
  if (env.NODE_ENV === 'test' || Boolean(env.NODE_TEST_CONTEXT)) return true
  return execArgv.some(arg => arg === '--test' || arg.startsWith('--test='))
}

function disabledReason(env: NodeJS.ProcessEnv, injected: boolean): string | null {
  if (env.KOVO_DISABLE_UPDATE_CHECK === '1') return 'opt_out'
  if (env.KOVO_OFFLINE === '1') return 'offline_mode'
  if (!injected && isTestEnv(env)) return 'test_env'
  return null
}

function errorCode(error: unknown): string {
  const name = (error as { name?: string } | null)?.name
  if (name === 'AbortError' || name === 'TimeoutError') return 'timeout'
  return 'offline'
}

async function fetchLatestRelease(fetchImpl: FetchLike, timeoutMs: number): Promise<LatestRelease> {
  const failed = (error: string): LatestRelease => ({ latestVersion: null, releaseUrl: null, releaseSummary: null, publishedAt: null, error })
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchImpl(UPDATE_CHECK_URL, {
      method: 'GET',
      headers: { accept: 'application/vnd.github+json', 'user-agent': 'kovo' },
      redirect: 'error',
      credentials: 'omit',
      signal: controller.signal,
    })
    if (!res.ok) return failed(`http_${res.status}`)
    const length = Number(res.headers.get('content-length') ?? 0)
    if (length > MAX_RESPONSE_BYTES) return failed('oversized')
    const text = await res.text()
    if (text.length > MAX_RESPONSE_BYTES) return failed('oversized')
    const body = JSON.parse(text) as { tag_name?: unknown; body?: unknown; published_at?: unknown; draft?: unknown; prerelease?: unknown }
    const latestVersion = usableVersion(body?.tag_name)
    if (!latestVersion || body.draft === true || body.prerelease === true) return failed('no_release')
    const publishedAt = typeof body.published_at === 'string' && Number.isFinite(Date.parse(body.published_at)) ? body.published_at : null
    return {
      latestVersion,
      releaseUrl: `${RELEASES_BASE_URL}/tag/v${encodeURIComponent(latestVersion)}`,
      releaseSummary: extractReleaseSummary(body.body),
      publishedAt,
    }
  } catch (error) {
    return failed(error instanceof SyntaxError ? 'bad_json' : errorCode(error))
  } finally {
    clearTimeout(timer)
  }
}

function toStatus(currentVersion: string | null, release: LatestRelease): KovoUpdateStatus {
  const cmp = currentVersion && release.latestVersion ? compareSemver(release.latestVersion, currentVersion) : null
  return {
    currentVersion,
    latestVersion: release.latestVersion,
    updateAvailable: cmp === 1,
    releaseUrl: release.releaseUrl,
    releaseSummary: release.releaseSummary,
    publishedAt: release.publishedAt,
    ...(release.error ? { error: release.error } : {}),
  }
}

function disabledStatus(currentVersion: string | null, reason: string): KovoUpdateStatus {
  return { currentVersion, latestVersion: null, updateAvailable: false, releaseUrl: null, releaseSummary: null, publishedAt: null, disabled: true, error: reason }
}

/** Canonical outbound path: public GitHub API only, via `EgressGateway` (DNS-pinned, SSRF-checked, no redirects). */
function gatewayFetch(timeoutMs: number): FetchLike {
  return (input, init) => egressFetch(input, init, {
    followRedirects: false,
    timeoutMs,
    maxResponseBytes: MAX_RESPONSE_BYTES,
  })
}

function refresh(opts: CheckForKovoUpdateOptions, store: UpdateCheckStore, now: () => number): Promise<LatestRelease> {
  if (store.inflight) return store.inflight
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const fetchImpl: FetchLike = opts.fetchImpl ?? gatewayFetch(timeoutMs)
  const pending = fetchLatestRelease(fetchImpl, timeoutMs).then(release => {
    store.entry = { release, expiresAt: now() + (release.error ? FAILURE_TTL_MS : TTL_MS) }
    return release
  })
  store.inflight = pending
  void pending.finally(() => {
    if (store.inflight === pending) store.inflight = null
  })
  return pending
}

/** Check GitHub for a newer Kovo release (cached 6h, deduplicated, 3s timeout, never throws). */
export async function checkForKovoUpdate(opts: CheckForKovoUpdateOptions = {}): Promise<KovoUpdateStatus> {
  const env = opts.env ?? process.env
  const now = opts.now ?? Date.now
  const store = opts.store ?? processStore
  const currentVersion = opts.currentVersion !== undefined ? usableVersion(opts.currentVersion) : getCurrentKovoVersion(env)
  const reason = disabledReason(env, Boolean(opts.fetchImpl))
  if (reason) return disabledStatus(currentVersion, reason)
  if (!opts.force && store.entry && store.entry.expiresAt > now()) return toStatus(currentVersion, store.entry.release)
  return toStatus(currentVersion, await refresh(opts, store, now))
}

/**
 * Non-blocking variant for page loaders: returns the cached status (or null when the cache is cold)
 * and kicks off a background `checkForKovoUpdate` when stale, so `workspaceData` never waits on GitHub.
 */
export function peekKovoUpdateStatus(opts: CheckForKovoUpdateOptions = {}): KovoUpdateStatus | null {
  const env = opts.env ?? process.env
  const now = opts.now ?? Date.now
  const store = opts.store ?? processStore
  const currentVersion = opts.currentVersion !== undefined ? usableVersion(opts.currentVersion) : getCurrentKovoVersion(env)
  const reason = disabledReason(env, Boolean(opts.fetchImpl))
  if (reason) return disabledStatus(currentVersion, reason)
  // Unknown running version (dev build): nothing to compare, so never touch the network.
  if (!currentVersion) return null
  if (store.entry && store.entry.expiresAt > now()) return toStatus(currentVersion, store.entry.release)
  void checkForKovoUpdate({ ...opts, currentVersion, store, force: true }).catch(() => {})
  return store.entry ? toStatus(currentVersion, store.entry.release) : null
}
