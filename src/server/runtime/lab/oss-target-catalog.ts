/**
 * C27-E13 fresh-OSS target catalog for the local hunter factory (`scripts/oss-hunter-factory.mjs`).
 *
 *   - strict cohort manifest loader (allowlisted keys only: a manifest can never ask for submission or egress);
 *   - coordinated-disclosure preflight: a target is eligible only with a `SECURITY.md` (GitHub's root / `.github/` /
 *     `docs/` locations) or a manifest-asserted GitHub private vulnerability reporting (PVR) channel;
 *   - `(repo, sha)` dedupe ledger (`~/.config/kovo/oss-factory-ledger.json`, owner-only, atomic rename writes);
 *   - local-only / zero-auto-submit policy guard: findings stay on this host for human triage.
 *
 * Defensive QA only: the factory boots authorized upstream checkouts in an air-gapped local lab; nothing here talks
 * to the network.
 */
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'

/** Physical read bound on a cohort manifest. */
const MAX_OSS_MANIFEST_BYTES = 1_048_576
/** Physical read bound on the dedupe ledger (fails closed instead of truncating history). */
const MAX_OSS_FACTORY_LEDGER_BYTES = 8_388_608

const REPO_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}$/
const SHA_RE = /^[0-9a-f]{40}$/
const COHORT_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const ROLE_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/
const MANIFEST_KEYS = new Set(['cohort', 'targets', 'policy'])
const TARGET_KEYS = new Set([
  'repo',
  'sha',
  'checkout',
  'composeFile',
  'dockerfile',
  'internalPort',
  'healthPath',
  'seedCommand',
  'personaRoles',
  'tenants',
  'githubPvr',
])
/** GitHub's recognized security-policy locations (repo root, `.github/`, `docs/`). */
const SECURITY_POLICY_DIRS = ['', '.github', 'docs']

export interface OssCatalogTarget {
  readonly repo: string
  readonly sha: string
  /** Absolute local checkout directory (manifest-relative paths resolve against the manifest directory). */
  readonly checkout: string
  readonly composeFile?: string
  readonly dockerfile?: string
  readonly internalPort?: number
  readonly healthPath?: string
  readonly seedCommand?: string
  readonly personaRoles: readonly string[]
  readonly tenants: number
  /** Manifest-asserted GitHub private vulnerability reporting (PVR) channel. */
  readonly githubPvr: boolean
}

export interface OssCohortManifest {
  readonly cohort: string
  readonly targets: readonly OssCatalogTarget[]
}

export type DisclosureChannel = 'security_md' | 'github_pvr' | 'security_md+github_pvr' | 'none'

export interface DisclosurePreflight {
  readonly eligible: boolean
  readonly channel: DisclosureChannel
  /** Checkout-relative path of the security policy file, when present. */
  readonly securityPolicy?: string
}

export interface OssFactoryLedgerEntry {
  readonly repo: string
  readonly sha: string
  readonly cohort: string
  readonly status: 'onboarded' | 'scanned' | 'failed'
  readonly at: string
}

export interface OssFactoryLedger {
  readonly version: 1
  readonly entries: readonly OssFactoryLedgerEntry[]
}

export type OssTargetDecision =
  | 'scan'
  | 'skip_ledgered'
  | 'skip_no_disclosure_channel'
  | 'skip_missing_checkout'

export interface OssTargetPlan {
  readonly target: OssCatalogTarget
  readonly decision: OssTargetDecision
  readonly disclosure: DisclosurePreflight
}

function fail(message: string): never {
  throw new Error(`OSS cohort manifest rejected: ${message}`)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function optionalString(raw: Record<string, unknown>, key: string, at: string): string | undefined {
  const value = raw[key]
  if (value === undefined) return undefined
  if (typeof value !== 'string' || !value.trim()) fail(`${at}.${key} must be a non-empty string`)
  return value.trim()
}

function parseTarget(raw: unknown, index: number, baseDir: string): OssCatalogTarget {
  const at = `targets[${index}]`
  if (!isRecord(raw)) fail(`${at} must be an object`)
  for (const key of Object.keys(raw))
    if (!TARGET_KEYS.has(key)) fail(`${at} has unsupported key "${key}"`)
  const repo = optionalString(raw, 'repo', at)
  if (!repo || !REPO_RE.test(repo)) fail(`${at}.repo must be "<owner>/<name>"`)
  const sha = optionalString(raw, 'sha', at)?.toLowerCase()
  if (!sha || !SHA_RE.test(sha)) fail(`${at}.sha must be a full 40-hex commit sha`)
  const checkoutRaw = optionalString(raw, 'checkout', at)
  if (!checkoutRaw) fail(`${at}.checkout is required (local checkout directory)`)
  const internalPort = raw.internalPort
  if (
    internalPort !== undefined &&
    (!Number.isInteger(internalPort) || Number(internalPort) < 1 || Number(internalPort) > 65_535)
  ) {
    fail(`${at}.internalPort must be a TCP port`)
  }
  const roles = raw.personaRoles ?? []
  if (!Array.isArray(roles) || roles.some(r => typeof r !== 'string' || !ROLE_RE.test(r))) {
    fail(`${at}.personaRoles must be lowercase role labels`)
  }
  const tenants = raw.tenants ?? 2
  if (!Number.isInteger(tenants) || Number(tenants) < 1 || Number(tenants) > 4)
    fail(`${at}.tenants must be 1..4`)
  const pvr = raw.githubPvr ?? false
  if (typeof pvr !== 'boolean') fail(`${at}.githubPvr must be a boolean`)
  const composeFile = optionalString(raw, 'composeFile', at)
  const dockerfile = optionalString(raw, 'dockerfile', at)
  const healthPath = optionalString(raw, 'healthPath', at)
  if (healthPath !== undefined && !healthPath.startsWith('/'))
    fail(`${at}.healthPath must start with "/"`)
  const seedCommand = optionalString(raw, 'seedCommand', at)
  return {
    repo,
    sha,
    checkout: isAbsolute(checkoutRaw) ? checkoutRaw : resolve(baseDir, checkoutRaw),
    ...(composeFile ? { composeFile } : {}),
    ...(dockerfile ? { dockerfile } : {}),
    ...(internalPort !== undefined ? { internalPort: Number(internalPort) } : {}),
    ...(healthPath ? { healthPath } : {}),
    ...(seedCommand ? { seedCommand } : {}),
    personaRoles: roles as string[],
    tenants: Number(tenants),
    githubPvr: pvr,
  }
}

/** Parse a cohort manifest (JSON text). `baseDir` anchors relative checkout paths. */
function parseOssCohortManifest(text: string, baseDir: string): OssCohortManifest {
  if (Buffer.byteLength(text, 'utf8') > MAX_OSS_MANIFEST_BYTES)
    fail(`exceeds ${MAX_OSS_MANIFEST_BYTES} bytes`)
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    fail(`invalid JSON (${err instanceof Error ? err.name : 'parse error'})`)
  }
  if (!isRecord(raw)) fail('root must be an object')
  for (const key of Object.keys(raw))
    if (!MANIFEST_KEYS.has(key)) fail(`unsupported top-level key "${key}"`)
  if (raw.policy !== undefined) assertOssFactoryPolicy(raw.policy)
  const cohort = raw.cohort
  if (typeof cohort !== 'string' || !COHORT_RE.test(cohort)) fail('cohort must be a short slug')
  if (!Array.isArray(raw.targets) || raw.targets.length === 0)
    fail('targets must be a non-empty array')
  const targets = raw.targets.map((t, i) => parseTarget(t, i, baseDir))
  const seen = new Set<string>()
  for (const t of targets) {
    const key = ossFactoryLedgerKey(t.repo, t.sha)
    if (seen.has(key)) fail(`duplicate target ${key}`)
    seen.add(key)
  }
  return { cohort, targets }
}

export function loadOssCohortManifest(path: string): OssCohortManifest {
  const abs = resolve(path)
  if (statSync(abs).size > MAX_OSS_MANIFEST_BYTES) fail(`exceeds ${MAX_OSS_MANIFEST_BYTES} bytes`)
  return parseOssCohortManifest(readFileSync(abs, 'utf8'), dirname(abs))
}

/**
 * Strict local-only / zero-auto-submit guard. The only accepted policy is `{ localOnly: true, autoSubmit: false }`
 * (keys optional); anything else (submission, upstream reporting, egress) throws.
 */
export function assertOssFactoryPolicy(policy: unknown): void {
  if (!isRecord(policy)) throw new Error('OSS factory policy must be an object.')
  for (const [key, value] of Object.entries(policy)) {
    if (key === 'localOnly' && value === true) continue
    if (key === 'autoSubmit' && value === false) continue
    throw new Error(
      `OSS factory policy refuses "${key}": scans stay local-only and nothing is ever auto-submitted.`,
    )
  }
}

/** Coordinated-disclosure preflight over a local checkout (read-only; no network). */
function preflightDisclosureChannel(
  target: Pick<OssCatalogTarget, 'checkout' | 'githubPvr'>,
): DisclosurePreflight {
  let securityPolicy: string | undefined
  for (const dir of SECURITY_POLICY_DIRS) {
    const abs = join(target.checkout, dir)
    if (!existsSync(abs) || !statSync(abs).isDirectory()) continue
    const name = readdirSync(abs).find(entry => entry.toLowerCase() === 'security.md')
    if (!name) continue
    const file = join(abs, name)
    if (statSync(file).isFile() && readFileSync(file, 'utf8').trim().length > 0) {
      securityPolicy = dir ? `${dir}/${name}` : name
      break
    }
  }
  const pvr = target.githubPvr
  const channel: DisclosureChannel = securityPolicy
    ? pvr
      ? 'security_md+github_pvr'
      : 'security_md'
    : pvr
      ? 'github_pvr'
      : 'none'
  return { eligible: channel !== 'none', channel, ...(securityPolicy ? { securityPolicy } : {}) }
}

export function ossFactoryLedgerKey(repo: string, sha: string): string {
  return `${repo.toLowerCase()}@${sha.toLowerCase()}`
}

/** `${stateDir:-~/.config/kovo}/oss-factory-ledger.json`. */
export function defaultOssFactoryLedgerPath(stateDir?: string): string {
  return join(stateDir || join(homedir(), '.config', 'kovo'), 'oss-factory-ledger.json')
}

/** Load the dedupe ledger; a missing file is empty, an oversized or malformed one fails closed. */
export function loadOssFactoryLedger(path: string): OssFactoryLedger {
  if (!existsSync(path)) return { version: 1, entries: [] }
  if (statSync(path).size > MAX_OSS_FACTORY_LEDGER_BYTES) {
    throw new Error(
      `OSS factory ledger exceeds ${MAX_OSS_FACTORY_LEDGER_BYTES} bytes; archive it before continuing.`,
    )
  }
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  if (!isRecord(raw) || raw.version !== 1 || !Array.isArray(raw.entries)) {
    throw new Error('OSS factory ledger is malformed (expected { version: 1, entries: [] }).')
  }
  return { version: 1, entries: raw.entries as OssFactoryLedgerEntry[] }
}

/** Append one entry (atomic tmp + rename; directory 0700, file 0600). */
export function appendOssFactoryLedgerEntry(
  path: string,
  entry: OssFactoryLedgerEntry,
): OssFactoryLedger {
  const ledger = loadOssFactoryLedger(path)
  const next: OssFactoryLedger = { version: 1, entries: [...ledger.entries, entry] }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
  return next
}

/** Decide per target: ledger dedupe first, then checkout presence, then the disclosure-channel preflight. */
export function planOssCohort(
  manifest: OssCohortManifest,
  ledger: OssFactoryLedger,
): OssTargetPlan[] {
  const done = new Set(
    ledger.entries.filter(e => e.status !== 'failed').map(e => ossFactoryLedgerKey(e.repo, e.sha)),
  )
  return manifest.targets.map(target => {
    const none: DisclosurePreflight = { eligible: false, channel: 'none' }
    if (done.has(ossFactoryLedgerKey(target.repo, target.sha))) {
      return { target, decision: 'skip_ledgered', disclosure: none }
    }
    if (!existsSync(target.checkout) || !statSync(target.checkout).isDirectory()) {
      return { target, decision: 'skip_missing_checkout', disclosure: none }
    }
    const disclosure = preflightDisclosureChannel(target)
    return {
      target,
      decision: disclosure.eligible ? 'scan' : 'skip_no_disclosure_channel',
      disclosure,
    }
  })
}
