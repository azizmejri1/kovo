/**
 * WB-2 SCA lockfile scanner (white-box-first pure v9).
 *
 * Deterministic, zero-network extraction of pinned dependency versions from the lockfiles / manifests an
 * app directory resolves against (including the nearest monorepo-root lockfile when the app has none),
 * optionally enriched with `trivy fs` vulnerability output (invoked via `execFile` with explicit argv —
 * never a shell string) and a small built-in catalog of high-signal web-framework advisories whose live
 * reachability is configuration-dependent. Results are merged and deduplicated by `(packageName, cveId)`.
 *
 * The scanner only produces dependency facts; `sca-config-correlator.ts` decides whether the vulnerable
 * surface is actually enabled by the app's configuration.
 */
import { execFile } from 'node:child_process'
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, join, relative, sep } from 'node:path'
import {
  matchingRange, normalizePyName, parseGoMod, parsePackageJson, parsePackageLock, parsePnpmLock, parsePoetryLock, parsePyproject,
  parseRequirements, parseYarnLock,
} from './sca-lockfile-parsers.ts'
import type { RawDep, ScaAdvisoryRange } from './sca-lockfile-parsers.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'

export type { ScaAdvisoryRange } from './sca-lockfile-parsers.ts'

export type ScaEcosystem = 'npm' | 'pypi' | 'go'
export type ScaSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type ScaVulnClass =
  | 'auth_bypass' | 'access_control' | 'password_recovery' | 'sqli' | 'xss' | 'ssrf' | 'open_redirect'
  | 'path_traversal' | 'code_injection' | 'command_injection' | 'xxe' | 'info_disclosure' | 'cache_poisoning'
  | 'csrf' | 'request_smuggling' | 'prototype_pollution' | 'deserialization' | 'dos' | 'dependency_vuln'

/** App-surface features a vulnerability may require before it is live-reachable (see the correlator). */
export type ScaSurfaceKind =
  | 'password_recovery' | 'self_registration' | 'auth_collection' | 'public_read' | 'public_create'
  | 'json_where_filter' | 'graphql' | 'middleware' | 'server_actions' | 'pages_router' | 'redirect'

export interface PinnedDependency {
  readonly ecosystem: ScaEcosystem
  readonly name: string
  readonly version: string
  /** Repo-root-relative POSIX path of the lockfile / manifest that pinned this version. */
  readonly lockfile: string
  readonly line?: number
  /** Build/dev-only dependency (dev flag in the lockfile, or declared only under the app's dev deps). */
  readonly dev: boolean
  /** Declared directly by the app's own manifest (or the nearest manifest when the app has none). */
  readonly direct: boolean
}


/** Data-driven advisory catalog entry (built-in or caller-supplied). */
export interface ScaAdvisoryEntry {
  readonly id: string
  readonly ecosystem: ScaEcosystem
  readonly packageName: string
  readonly cveIds: readonly string[]
  readonly severity: ScaSeverity
  readonly vulnClass: ScaVulnClass
  readonly title: string
  readonly affected: readonly ScaAdvisoryRange[]
  /** All listed surfaces must be enabled by app config for a `confirmed_config_match`. */
  readonly requiredSurfaces: readonly ScaSurfaceKind[]
}

export type ScaRecordSource = 'trivy' | 'catalog' | 'trivy+catalog'

export interface ScaVulnerabilityRecord {
  readonly ecosystem: ScaEcosystem
  readonly packageName: string
  readonly installedVersion: string
  readonly fixedVersion?: string
  readonly matchedRange?: ScaAdvisoryRange
  readonly advisoryId: string
  readonly cveIds: readonly string[]
  readonly severity: ScaSeverity
  readonly vulnClass: ScaVulnClass
  readonly title: string
  readonly description?: string
  readonly lockfile: string
  readonly line?: number
  readonly dev: boolean
  readonly direct: boolean
  readonly source: ScaRecordSource
  readonly catalogId?: string
  readonly requiredSurfaces?: readonly ScaSurfaceKind[]
}

export type TrivyStatus = 'disabled' | 'unavailable' | 'ok' | 'timeout' | 'error' | 'not_run'
export interface TrivyRunReport {
  readonly dir: string
  readonly status: TrivyStatus
  readonly mode?: 'offline' | 'online'
  readonly detail?: string
  readonly findings: number
}

export interface ScaScanResult {
  /** Repo-root-relative POSIX path of the app directory (`.` when the app is the repo root). */
  readonly appRelPath: string
  readonly repoRoot: string
  readonly lockfiles: readonly string[]
  /** App-local manifests (e.g. `apps/web/package.json`) used for direct/dev classification. */
  readonly appManifests: readonly string[]
  readonly dependencies: readonly PinnedDependency[]
  readonly vulnerabilities: readonly ScaVulnerabilityRecord[]
  readonly trivy: { readonly status: TrivyStatus; readonly runs: readonly TrivyRunReport[] }
  readonly warnings: readonly string[]
}

export type TrivyRunOutcome =
  | { readonly ok: true; readonly stdout: string }
  | { readonly ok: false; readonly reason: 'not_found' | 'timeout' | 'failed'; readonly detail?: string }
/** Injectable `trivy` invocation (argv array only — the default uses `execFile`, never a shell). */
export type TrivyRunner = (args: readonly string[], opts: { readonly cwd: string; readonly timeoutMs: number }) => Promise<TrivyRunOutcome>

export interface ScaScanOptions {
  /** Jail root: lockfile discovery never walks above it. Defaults to the nearest ancestor holding `.git`. */
  readonly repoRoot?: string
  /** Replaces the built-in advisory catalog (e.g. for tests or an operator-curated feed). */
  readonly catalog?: readonly ScaAdvisoryEntry[]
  readonly trivy?: 'auto' | 'off'
  readonly trivyTimeoutMs?: number
  readonly trivyRunner?: TrivyRunner
  readonly env?: NodeJS.ProcessEnv
}

const LOCKFILE_READ_CAP_BYTES = 48 * 1024 * 1024
const MANIFEST_READ_CAP_BYTES = 2 * 1024 * 1024
const TRIVY_DEFAULT_TIMEOUT_MS = 90_000
const TRIVY_MAX_BUFFER_BYTES = 128 * 1024 * 1024
const ANCESTOR_SEARCH_LEVELS = 6
const NPM_LOCKFILES: readonly string[] = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']

// ---------------------------------------------------------------------------------------------------------
// Built-in advisory catalog: small, high-signal web-framework / auth advisories whose live reachability
// depends on app configuration. Trivy output (when available) always takes precedence and is enriched.
// ---------------------------------------------------------------------------------------------------------
const BUILTIN_ADVISORIES: readonly ScaAdvisoryEntry[] = [
  {
    id: 'next-middleware-subrequest-bypass', ecosystem: 'npm', packageName: 'next', cveIds: ['CVE-2025-29927'], severity: 'critical',
    vulnClass: 'auth_bypass', title: 'Next.js middleware authorization bypass via internal subrequest header',
    affected: [
      { introduced: '11.1.4', fixed: '12.3.5' }, { introduced: '13.0.0', fixed: '13.5.9' },
      { introduced: '14.0.0', fixed: '14.2.25' }, { introduced: '15.0.0', fixed: '15.2.3' },
    ],
    requiredSurfaces: ['middleware'],
  },
  {
    id: 'next-root-pathname-authz-bypass', ecosystem: 'npm', packageName: 'next', cveIds: ['CVE-2024-51479'], severity: 'high',
    vulnClass: 'auth_bypass', title: 'Next.js pathname-based middleware authorization bypass for root-level routes',
    affected: [{ introduced: '9.5.5', fixed: '14.2.15' }], requiredSurfaces: ['middleware'],
  },
  {
    id: 'next-server-actions-ssrf', ecosystem: 'npm', packageName: 'next', cveIds: ['CVE-2024-34351'], severity: 'high',
    vulnClass: 'ssrf', title: 'Next.js Server Actions host-header SSRF on redirect',
    affected: [{ introduced: '13.4.0', fixed: '14.1.1' }], requiredSurfaces: ['server_actions'],
  },
  {
    id: 'next-pages-cache-poisoning', ecosystem: 'npm', packageName: 'next', cveIds: ['CVE-2024-46982'], severity: 'high',
    vulnClass: 'cache_poisoning', title: 'Next.js pages-router cache poisoning of non-dynamic SSR routes',
    affected: [{ introduced: '13.5.1', fixed: '13.5.7' }, { introduced: '14.0.0', fixed: '14.2.10' }], requiredSurfaces: ['pages_router'],
  },
  {
    id: 'express-redirect-open-redirect', ecosystem: 'npm', packageName: 'express', cveIds: ['CVE-2024-29041'], severity: 'medium',
    vulnClass: 'open_redirect', title: 'Express open redirect via malformed URL in res.location / res.redirect',
    affected: [{ fixed: '4.19.2' }], requiredSurfaces: ['redirect'],
  },
  {
    id: 'express-redirect-xss', ecosystem: 'npm', packageName: 'express', cveIds: ['CVE-2024-43796'], severity: 'low',
    vulnClass: 'xss', title: 'Express reflected script injection in res.redirect',
    affected: [{ fixed: '4.20.0' }], requiredSurfaces: ['redirect'],
  },
  {
    id: 'next-auth-user-mocking', ecosystem: 'npm', packageName: 'next-auth', cveIds: ['CVE-2023-48309'], severity: 'medium',
    vulnClass: 'auth_bypass', title: 'NextAuth.js possible user mocking that bypasses basic authentication',
    affected: [{ fixed: '4.24.5' }], requiredSurfaces: [],
  },
  {
    id: 'strapi-private-field-filtering', ecosystem: 'npm', packageName: '@strapi/strapi', cveIds: ['CVE-2023-22894'], severity: 'high',
    vulnClass: 'info_disclosure', title: 'Strapi response control via filtering on private fields',
    affected: [{ fixed: '4.8.0' }], requiredSurfaces: [],
  },
  {
    id: 'directus-file-import-ssrf', ecosystem: 'npm', packageName: 'directus', cveIds: ['CVE-2023-26492'], severity: 'medium',
    vulnClass: 'ssrf', title: 'Directus SSRF via file import with DNS rebinding',
    affected: [{ fixed: '9.23.0' }], requiredSurfaces: [],
  },
  {
    id: 'jsonwebtoken-insecure-default-algorithms', ecosystem: 'npm', packageName: 'jsonwebtoken', cveIds: ['CVE-2022-23540'], severity: 'high',
    vulnClass: 'auth_bypass', title: 'jsonwebtoken insecure default algorithm acceptance in verify()',
    affected: [{ fixed: '9.0.0' }], requiredSurfaces: [],
  },
]

// ---------------------------------------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------------------------------------
const toPosix = (p: string): string => (sep === '/' ? p : p.split(sep).join('/'))
const relTo = (root: string, full: string): string => toPosix(relative(root, full)) || '.'
const isInside = (root: string, candidate: string): boolean => candidate === root || candidate.startsWith(`${root}${sep}`)

/** Reads a regular, non-symlinked file under the size cap (symlinks could escape the repo jail). */
function readCapped(path: string, cap: number): string | null {
  try {
    const st = lstatSync(path)
    if (!st.isFile() || st.size > cap) return null
    return readFileSync(path, 'utf8')
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------------------------------------
function resolveRepoRoot(appAbs: string, explicit?: string): string {
  if (explicit) {
    const root = realpathSync(explicit)
    if (!isInside(root, appAbs)) throw new Error('sca-lockfile-scanner: appDir must be inside repoRoot')
    return root
  }
  let dir = appAbs
  for (let level = 0; level <= ANCESTOR_SEARCH_LEVELS; level += 1) {
    if (existsSync(join(dir, '.git'))) return dir
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return appAbs
}

/** App dir first, then each ancestor up to (and including) the jail root. */
function ancestorChain(appAbs: string, root: string): string[] {
  const chain: string[] = []
  for (let dir = appAbs; isInside(root, dir); dir = dirname(dir)) {
    chain.push(dir)
    if (dir === root || dirname(dir) === dir) break
  }
  return chain
}

function nearestWith(chain: readonly string[], predicate: (dir: string) => boolean): string | null {
  for (const dir of chain) if (predicate(dir)) return dir
  return null
}

const isFile = (p: string): boolean => {
  try { return statSync(p).isFile() } catch { return false }
}

function pythonFilesIn(dir: string): string[] {
  let names: string[] = []
  try { names = readdirSync(dir) } catch { return [] }
  const out = names.filter(n => (n.startsWith('requirements') && n.endsWith('.txt')) || n === 'pyproject.toml' || n === 'poetry.lock')
  if (names.includes('requirements')) {
    try {
      for (const n of readdirSync(join(dir, 'requirements'))) if (n.endsWith('.txt')) out.push(join('requirements', n))
    } catch { /* not a directory: no nested requirements */ }
  }
  return out.filter(n => isFile(join(dir, n))).sort()
}

// ---------------------------------------------------------------------------------------------------------
// Trivy integration
// ---------------------------------------------------------------------------------------------------------
/**
 * Single-flight `trivy` runner: invocations queue through one slot so concurrent app scans never contend for
 * the shared Trivy DB/cache lock (a contended lock fails a whole app's scan). The first call warms the DB
 * (offline attempt -> online fallback); every later call's offline `--skip-db-update` attempt then succeeds.
 * Each call's timeout only starts once it holds the slot. Deadlock-free: a settled call always frees the slot.
 */
export function serializeTrivyRunner(base: TrivyRunner): TrivyRunner {
  let tail: Promise<unknown> = Promise.resolve()
  return (args, opts) => {
    const run = tail.then(() => base(args, opts), () => base(args, opts))
    tail = run.then(() => undefined, () => undefined)
    return run
  }
}

const execTrivy: TrivyRunner = (args, opts) => new Promise(resolve => {
  execFile('trivy', [...args], {
    cwd: opts.cwd, timeout: opts.timeoutMs, killSignal: 'SIGKILL', maxBuffer: TRIVY_MAX_BUFFER_BYTES, windowsHide: true,
    env: { ...runtimeConfigEnv(), TRIVY_NO_PROGRESS: 'true' },
  }, (err, stdout, stderr) => {
    if (!err) { resolve({ ok: true, stdout: String(stdout) }); return }
    const e = err as NodeJS.ErrnoException & { killed?: boolean; signal?: string | null }
    if (e.code === 'ENOENT') resolve({ ok: false, reason: 'not_found' })
    else if (e.killed || e.signal === 'SIGKILL') resolve({ ok: false, reason: 'timeout' })
    else resolve({ ok: false, reason: 'failed', detail: String(stderr || e.message).trim().slice(0, 240) })
  })
})

/**
 * Default `trivy` runner (argv only via `execFile`, never a shell), process-wide serialized through
 * {@link serializeTrivyRunner} so parallel scans (and concurrent runs in one process) share the DB lock safely.
 * Exported so callers can memoize it per scan.
 */
export const defaultTrivyRunner: TrivyRunner = serializeTrivyRunner(execTrivy)

const TRIVY_OFFLINE_ARGS: readonly string[] = ['fs', '--scanners', 'vuln', '--format', 'json', '--quiet', '--skip-db-update', '--offline-scan']
const TRIVY_ONLINE_ARGS: readonly string[] = ['fs', '--scanners', 'vuln', '--format', 'json', '--quiet']

const CWE_CLASS: ReadonlyMap<string, ScaVulnClass> = new Map<string, ScaVulnClass>([
  ['CWE-89', 'sqli'], ['CWE-564', 'sqli'], ['CWE-943', 'sqli'], ['CWE-79', 'xss'], ['CWE-80', 'xss'], ['CWE-918', 'ssrf'],
  ['CWE-601', 'open_redirect'], ['CWE-22', 'path_traversal'], ['CWE-23', 'path_traversal'], ['CWE-35', 'path_traversal'],
  ['CWE-94', 'code_injection'], ['CWE-95', 'code_injection'], ['CWE-1336', 'code_injection'], ['CWE-77', 'command_injection'],
  ['CWE-78', 'command_injection'], ['CWE-611', 'xxe'], ['CWE-640', 'password_recovery'], ['CWE-620', 'password_recovery'],
  ['CWE-287', 'auth_bypass'], ['CWE-288', 'auth_bypass'], ['CWE-290', 'auth_bypass'], ['CWE-306', 'auth_bypass'], ['CWE-347', 'auth_bypass'],
  ['CWE-284', 'access_control'], ['CWE-285', 'access_control'], ['CWE-639', 'access_control'], ['CWE-862', 'access_control'], ['CWE-863', 'access_control'],
  ['CWE-200', 'info_disclosure'], ['CWE-359', 'info_disclosure'], ['CWE-201', 'info_disclosure'], ['CWE-525', 'cache_poisoning'],
  ['CWE-349', 'cache_poisoning'], ['CWE-352', 'csrf'], ['CWE-444', 'request_smuggling'], ['CWE-1321', 'prototype_pollution'],
  ['CWE-502', 'deserialization'], ['CWE-400', 'dos'], ['CWE-1333', 'dos'], ['CWE-770', 'dos'], ['CWE-674', 'dos'],
])

function classFromCwes(cwes: unknown): ScaVulnClass {
  if (!Array.isArray(cwes)) return 'dependency_vuln'
  let fallback: ScaVulnClass | null = null
  for (const c of cwes) {
    const cls = typeof c === 'string' ? CWE_CLASS.get(c.trim().toUpperCase()) : undefined
    if (!cls) continue
    if (cls !== 'dos') return cls
    fallback = cls
  }
  return fallback ?? 'dependency_vuln'
}

function normalizeSeverity(raw: unknown): ScaSeverity {
  const s = typeof raw === 'string' ? raw.toLowerCase() : ''
  return s === 'critical' || s === 'high' || s === 'medium' || s === 'low' ? s : 'unknown'
}

function trivyEcosystem(type: unknown): ScaEcosystem | null {
  const t = typeof type === 'string' ? type.toLowerCase() : ''
  if (t === 'npm' || t === 'yarn' || t === 'pnpm' || t === 'node-pkg' || t === 'bun') return 'npm'
  if (t === 'pip' || t === 'pipenv' || t === 'poetry' || t === 'uv' || t === 'python-pkg') return 'pypi'
  if (t === 'gomod' || t === 'gobinary') return 'go'
  return null
}

interface TrivyHit {
  ecosystem: ScaEcosystem; target: string; pkg: string; installed: string; fixed?: string; id: string
  severity: ScaSeverity; vulnClass: ScaVulnClass; title: string; description?: string
}

function parseTrivyJson(stdout: string): TrivyHit[] | null {
  let json: unknown
  try { json = JSON.parse(stdout) } catch { return null }
  if (!json || typeof json !== 'object') return null
  const results = (json as { Results?: unknown }).Results
  if (results === undefined || results === null) return []
  if (!Array.isArray(results)) return null
  const hits: TrivyHit[] = []
  for (const r of results) {
    if (!r || typeof r !== 'object') continue
    const res = r as { Target?: unknown; Type?: unknown; Vulnerabilities?: unknown }
    const eco = trivyEcosystem(res.Type)
    if (!eco || !Array.isArray(res.Vulnerabilities) || typeof res.Target !== 'string') continue
    for (const v of res.Vulnerabilities) {
      if (!v || typeof v !== 'object') continue
      const vv = v as Record<string, unknown>
      if (typeof vv.VulnerabilityID !== 'string' || typeof vv.PkgName !== 'string' || typeof vv.InstalledVersion !== 'string') continue
      hits.push({
        ecosystem: eco, target: toPosix(res.Target), pkg: eco === 'pypi' ? normalizePyName(vv.PkgName) : vv.PkgName,
        installed: vv.InstalledVersion, fixed: typeof vv.FixedVersion === 'string' && vv.FixedVersion ? vv.FixedVersion : undefined,
        id: vv.VulnerabilityID, severity: normalizeSeverity(vv.Severity), vulnClass: classFromCwes(vv.CweIDs),
        title: typeof vv.Title === 'string' ? vv.Title.slice(0, 200) : vv.VulnerabilityID,
        description: typeof vv.Description === 'string' ? vv.Description.slice(0, 400) : undefined,
      })
    }
  }
  return hits
}

async function runTrivyOnDir(dir: string, runner: TrivyRunner, timeoutMs: number): Promise<{ report: Omit<TrivyRunReport, 'dir' | 'findings'>; hits: TrivyHit[] }> {
  const attempt = async (mode: 'offline' | 'online'): Promise<{ outcome: TrivyRunOutcome; mode: 'offline' | 'online' }> => {
    const args = [...(mode === 'offline' ? TRIVY_OFFLINE_ARGS : TRIVY_ONLINE_ARGS), dir]
    return { outcome: await runner(args, { cwd: dir, timeoutMs }), mode }
  }
  let { outcome, mode } = await attempt('offline')
  if (!outcome.ok && outcome.reason === 'failed') ({ outcome, mode } = await attempt('online'))
  if (!outcome.ok) {
    const status: TrivyStatus = outcome.reason === 'not_found' ? 'unavailable' : outcome.reason === 'timeout' ? 'timeout' : 'error'
    return { report: { status, mode, detail: outcome.detail }, hits: [] }
  }
  const hits = parseTrivyJson(outcome.stdout)
  if (!hits) return { report: { status: 'error', mode, detail: 'trivy produced non-JSON or malformed report' }, hits: [] }
  return { report: { status: 'ok', mode }, hits }
}

function aggregateTrivyStatus(runs: readonly TrivyRunReport[]): TrivyStatus {
  if (runs.length === 0) return 'not_run'
  for (const s of ['ok', 'timeout', 'error', 'unavailable'] as const) if (runs.some(r => r.status === s)) return s
  return runs[0].status
}

// ---------------------------------------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------------------------------------
const depKey = (eco: ScaEcosystem, name: string): string => `${eco}\u0000${name}`
const SEVERITY_RANK: Readonly<Record<ScaSeverity, number>> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }

/**
 * Extract pinned dependencies for `appDir` (nearest lockfiles, monorepo-root fallback), then match them
 * against Trivy (when installed and enabled) and the advisory catalog. Never throws for missing/invalid
 * lockfiles — those surface as `warnings`; a misconfigured `repoRoot` (app outside the jail) does throw.
 */
export async function scanAppDependencies(appDir: string, opts: ScaScanOptions = {}): Promise<ScaScanResult> {
  const appAbs = realpathSync(appDir)
  const repoRoot = resolveRepoRoot(appAbs, opts.repoRoot)
  const chain = ancestorChain(appAbs, repoRoot)
  const warnings: string[] = []
  const lockfiles: string[] = [], appManifests: string[] = [], scanDirs = new Set<string>()
  const deps = new Map<string, PinnedDependency[]>()
  const addDeps = (eco: ScaEcosystem, raw: readonly RawDep[], lockRel: string, directSet?: { prod: Set<string>; dev: Set<string> }): void => {
    for (const r of raw) {
      const name = eco === 'pypi' ? normalizePyName(r.name) : r.name
      const declared = directSet ? directSet.prod.has(name) || directSet.dev.has(name) : r.direct === true
      const dev = directSet && declared ? directSet.dev.has(name) && !directSet.prod.has(name) : r.dev
      const key = depKey(eco, name)
      const list = deps.get(key) ?? []
      const same = list.findIndex(d => d.version === r.version)
      const dep: PinnedDependency = { ecosystem: eco, name, version: r.version, lockfile: lockRel, line: r.line, dev, direct: declared }
      if (same >= 0) list[same] = { ...list[same], dev: list[same].dev && dev, direct: list[same].direct || declared }
      else list.push(dep)
      deps.set(key, list)
    }
  }

  // npm family: app manifest drives direct/dev; nearest lockfile dir (monorepo root fallback) drives pins.
  const manifestPath = join(appAbs, 'package.json')
  const manifestText = readCapped(manifestPath, MANIFEST_READ_CAP_BYTES)
  const manifest = manifestText === null ? null : parsePackageJson(manifestText, warnings, relTo(repoRoot, manifestPath))
  if (manifest) appManifests.push(relTo(repoRoot, manifestPath))
  const npmDir = nearestWith(chain, d => NPM_LOCKFILES.some(f => isFile(join(d, f))))
  if (npmDir) {
    scanDirs.add(npmDir)
    const importerKey = relTo(npmDir, appAbs)
    for (const f of NPM_LOCKFILES) {
      const p = join(npmDir, f)
      if (!isFile(p)) continue
      const rel = relTo(repoRoot, p)
      const text = readCapped(p, LOCKFILE_READ_CAP_BYTES)
      if (text === null) { warnings.push(`${rel}: unreadable or exceeds lockfile size cap`); continue }
      lockfiles.push(rel)
      const raw = f === 'pnpm-lock.yaml' ? parsePnpmLock(text, importerKey) : f === 'yarn.lock' ? parseYarnLock(text) : parsePackageLock(text, warnings, rel)
      addDeps('npm', raw, rel, manifest ?? undefined)
    }
  } else if (manifest && manifest.exact.length > 0) {
    lockfiles.push(appManifests[0])
    addDeps('npm', manifest.exact, appManifests[0], manifest)
  }

  const pyDir = nearestWith(chain, d => pythonFilesIn(d).length > 0)
  if (pyDir) {
    scanDirs.add(pyDir)
    const files = pythonFilesIn(pyDir)
    const lockFirst = [...files.filter(f => f === 'poetry.lock'), ...files.filter(f => f !== 'poetry.lock')]
    for (const f of lockFirst) {
      const p = join(pyDir, f)
      const rel = relTo(repoRoot, p)
      const text = readCapped(p, LOCKFILE_READ_CAP_BYTES)
      if (text === null) { warnings.push(`${rel}: unreadable or exceeds lockfile size cap`); continue }
      const base = basename(f).toLowerCase()
      const raw = f === 'poetry.lock' ? parsePoetryLock(text) : f === 'pyproject.toml' ? parsePyproject(text)
        : parseRequirements(text, base.includes('dev') || base.includes('test'))
      if (raw.length === 0) continue
      lockfiles.push(rel)
      addDeps('pypi', raw, rel)
    }
  }

  const goDir = nearestWith(chain, d => isFile(join(d, 'go.mod')))
  if (goDir) {
    scanDirs.add(goDir)
    const p = join(goDir, 'go.mod'), rel = relTo(repoRoot, p)
    const text = readCapped(p, MANIFEST_READ_CAP_BYTES)
    if (text === null) warnings.push(`${rel}: unreadable or exceeds manifest size cap`)
    else { lockfiles.push(rel); addDeps('go', parseGoMod(text), rel) }
  }

  const dependencies = [...deps.values()].flat()
  const records = new Map<string, ScaVulnerabilityRecord>()
  const recordKey = (eco: ScaEcosystem, pkg: string, advisory: string): string => `${eco}\u0000${pkg}\u0000${advisory}`

  // 1) Trivy (authoritative when it runs).
  const env = opts.env ?? runtimeConfigEnv()
  const trivyEnabled = (opts.trivy ?? 'auto') === 'auto' && env.KOVO_SCA_TRIVY !== '0' && env.KOVO_SCA_TRIVY !== 'off'
  const runs: TrivyRunReport[] = []
  if (trivyEnabled && scanDirs.size > 0) {
    const runner = opts.trivyRunner ?? defaultTrivyRunner
    const envTimeout = Number(env.KOVO_SCA_TRIVY_TIMEOUT_MS)
    const timeoutMs = opts.trivyTimeoutMs ?? (Number.isFinite(envTimeout) && envTimeout > 0 ? envTimeout : TRIVY_DEFAULT_TIMEOUT_MS)
    const knownTargets = new Set(lockfiles)
    for (const dir of scanDirs) {
      const { report, hits } = await runTrivyOnDir(dir, runner, timeoutMs)
      let findings = 0
      for (const h of hits) {
        const targetRel = relTo(repoRoot, join(dir, h.target))
        if (!knownTargets.has(targetRel)) continue
        const pinned = (deps.get(depKey(h.ecosystem, h.pkg)) ?? []).find(d => d.version === h.installed)
        const cveIds = h.id.startsWith('CVE-') ? [h.id] : []
        const key = recordKey(h.ecosystem, h.pkg, h.id)
        const prev = records.get(key)
        if (prev && SEVERITY_RANK[prev.severity] >= SEVERITY_RANK[h.severity]) continue
        findings += 1
        records.set(key, {
          ecosystem: h.ecosystem, packageName: h.pkg, installedVersion: h.installed, fixedVersion: h.fixed, advisoryId: h.id, cveIds,
          severity: h.severity, vulnClass: h.vulnClass, title: h.title, description: h.description, lockfile: pinned?.lockfile ?? targetRel,
          line: pinned?.line, dev: pinned?.dev ?? false, direct: pinned?.direct ?? false, source: 'trivy',
        })
      }
      runs.push({ dir: relTo(repoRoot, dir), ...report, findings })
      if (report.status === 'unavailable') break
    }
  } else if (!trivyEnabled) {
    runs.push({ dir: '.', status: 'disabled', findings: 0 })
  }

  // 2) Catalog: enrich Trivy hits sharing a CVE, add catalog-only matches otherwise.
  const catalog = opts.catalog ?? BUILTIN_ADVISORIES
  for (const entry of catalog) {
    const name = entry.ecosystem === 'pypi' ? normalizePyName(entry.packageName) : entry.packageName
    for (const dep of deps.get(depKey(entry.ecosystem, name)) ?? []) {
      const range = matchingRange(dep.version, entry.affected)
      if (!range) continue
      const ids = entry.cveIds.length > 0 ? entry.cveIds : [entry.id]
      const existingKey = ids.map(id => recordKey(entry.ecosystem, name, id)).find(k => records.has(k))
      if (existingKey) {
        const prev = records.get(existingKey)!
        records.set(existingKey, {
          ...prev, source: prev.source === 'catalog' ? 'catalog' : 'trivy+catalog', catalogId: entry.id,
          matchedRange: range,
          requiredSurfaces: entry.requiredSurfaces, vulnClass: prev.vulnClass === 'dependency_vuln' ? entry.vulnClass : prev.vulnClass,
          cveIds: [...new Set([...prev.cveIds, ...entry.cveIds])],
        })
        continue
      }
      records.set(recordKey(entry.ecosystem, name, ids[0]), {
        ecosystem: entry.ecosystem, packageName: name, installedVersion: dep.version, fixedVersion: range.fixed, matchedRange: range,
        advisoryId: entry.cveIds[0] ?? entry.id, cveIds: [...entry.cveIds], severity: entry.severity, vulnClass: entry.vulnClass,
        title: entry.title, lockfile: dep.lockfile, line: dep.line, dev: dep.dev, direct: dep.direct, source: 'catalog',
        catalogId: entry.id, requiredSurfaces: entry.requiredSurfaces,
      })
    }
  }

  return {
    appRelPath: relTo(repoRoot, appAbs), repoRoot, lockfiles, appManifests, dependencies,
    vulnerabilities: [...records.values()], trivy: { status: aggregateTrivyStatus(runs), runs }, warnings,
  }
}
