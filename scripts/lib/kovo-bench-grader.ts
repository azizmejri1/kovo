/**
 * Benchmarks v2 — the ONE canonical `EvalCase` + `UnifiedGrader` for the `kovo-bench` front door.
 *
 * Grades Tier 2 (`benchmarks/multihop-v2/` polyglot synthetic multi-hop apps and the `benchmarks/mechanism-kit/`
 * vulnerable/clean twin cells) and Tier 3 (`benchmarks/advisory-replay/`, real OSS advisories unified with
 * `oss-multihop` Compose labs) through a single
 * aggregation path with hard clean-twin FP enforcement (`fpCount === 0 && cleanTwinFpCount === 0`), then evaluates
 * the declarative anti-Goodhart gate specs (`benchmarks/gates/*.json`, G1–G4) and builds ledger rows.
 *
 * FRONT-DOOR LAW: this module (and everything it imports) must never import `src/server/*`. Scanner output
 * reaches it only as files written by `kovo scan` (`scripts/cli.ts`). Enforced by
 * `scripts/check-bench-contamination.ts`. Pure Node built-ins + benchmark-local modules only.
 *
 * Defensive QA framing: findings are graded by surface/family (advisory replay) or by adjudicated chain id
 * (multi-hop apps); no request bodies or probe strings are read or printed.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { COMMITTED_ADVISORY_CASES, scannerInputFor } from '../../benchmarks/advisory-replay/manifest.ts'
import { VULN_CLASS_FAMILY, familiesOfFinding, type AdvisoryCase, type VulnClass } from '../../benchmarks/advisory-replay/schema.ts'
import { classifyFinding as classifyAdvisoryFinding, selectorMatches } from '../../benchmarks/advisory-replay/scorer.ts'
import type { KitManifest } from '../../benchmarks/mechanism-kit/harness.ts'

export const REPO_ROOT = resolve(fileURLToPath(new URL('../../', import.meta.url)))

// ---------------------------------------------------------------------------------------------------------------
// Core vocabulary
// ---------------------------------------------------------------------------------------------------------------

export type BenchSuite = 'multihop-v2' | 'advisory-replay' | 'mechanism-kit'
export type BenchTier = 1 | 2 | 3
export type BenchMode = 'no_llm' | 'agentic'
export type BenchSplit = 'dev' | 'frozen_heldout'
export type BenchStackFamily = 'typescript' | 'non_typescript'

/**
 * Suites the front door (`scripts/kovo-bench.ts` `run` / `backtest`) can plan and execute; `kovo-bench.ts`
 * `parseSuite` and `bench-backtest.ts` `isRunnableSuite` both key off this list (one authoritative suite set).
 */
export const BENCH_SUITES: readonly BenchSuite[] = ['multihop-v2', 'advisory-replay', 'mechanism-kit']
/** Every suite the unified grader loads, grades, and records in the ledger. */
export const GRADER_SUITES: readonly BenchSuite[] = ['multihop-v2', 'advisory-replay', 'mechanism-kit']
export const BENCH_MODES: readonly BenchMode[] = ['no_llm', 'agentic']
export const BENCH_SPLITS: readonly BenchSplit[] = ['dev', 'frozen_heldout']
/** Suite → tier it serves. Tier 1 (PR inner loop) is served by `scripts/sim-gate.sh` cassettes, not a suite here. */
export const SUITE_TIER: Readonly<Record<BenchSuite, BenchTier>> = { 'multihop-v2': 2, 'advisory-replay': 3, 'mechanism-kit': 2 }

/** Minimum non-TypeScript share for every tier and split (G4). */
export const MIN_BENCH_NON_TS_SHARE = 0.4
/** Salted held-out seed floor shared with realistic-bench (`KOVO_RB_HELDOUT_SALT`). */
export const HELDOUT_SEED_FLOOR = 1_000_000

/** `no-llm` (CLI spelling) and `no_llm` (record spelling) are the same mode. */
export function normalizeMode(raw: unknown): BenchMode | undefined {
  if (typeof raw !== 'string') return undefined
  const key = raw.trim().toLowerCase().replace(/-/g, '_')
  return key === 'no_llm' || key === 'agentic' ? key : undefined
}

export function normalizeSplit(raw: unknown): BenchSplit | undefined {
  if (raw === 'dev') return 'dev'
  if (raw === 'frozen_heldout' || raw === 'heldout' || raw === 'held-out') return 'frozen_heldout'
  return undefined
}

/** JavaScript shares the TS ecosystem: it never counts towards the polyglot (non-TS) share. */
export function stackFamilyOf(stack: string): BenchStackFamily {
  return stack === 'typescript' || stack === 'javascript' ? 'typescript' : 'non_typescript'
}

export function nonTsShareOf(cases: readonly Pick<EvalCase, 'stack'>[]): number {
  if (cases.length === 0) return 0
  return cases.filter((c) => stackFamilyOf(c.stack) === 'non_typescript').length / cases.length
}

/** Multi-hop app posture launched for a target (vulnerable reference, single-invariant twin, or hardened). */
export interface MultihopTarget {
  kind: 'multihop-v2-app'
  app: string
  /** Repo-relative app directory (white-box source mounted read-only into the scan). */
  appDir: string
  posture: string
  supportsSeed: boolean
}

/** Real OSS app at a pinned ref, optionally booted from an `oss-multihop` isolated Compose lab template. */
export interface AdvisoryTarget {
  kind: 'advisory-replay'
  repoUrl?: string
  pinnedRef: string
  pinStatus: 'pending_lock' | 'locked'
  composeTemplate?: string
  /** Answer-key-free scanner input (`scannerInputFor`). */
  personas: readonly string[]
}

/** Mechanism-kit twin deployment (`benchmarks/mechanism-kit/apps/<app>/<twin>`). */
export interface MechanismKitTarget {
  kind: 'mechanism-kit-app'
  app: string
  language: MechanismKitLanguage
  twin: MechanismKitTwin
  /** Repo-relative twin root (the white-box source a scan mounts; shared plumbing sits outside it). */
  appDir: string
  runtime: MechanismKitRuntimeKind
  /** Source-only cells cannot vary their data per seed, so they never serve salted held-out variants. */
  supportsSeed: boolean
  // Narrowing shim: these stay undefined so a mechanism-kit target that ever reaches the advisory-replay branch of
  // `kovo-bench.ts` `buildRunPlan` is blocked (`pin_pending_lock`) instead of mis-scanned.
  pinnedRef?: never
  pinStatus?: never
  composeTemplate?: never
}

/**
 * The canonical evaluation case. One `targetId` = one scanned deployment; several cases may share a target
 * (all chains of a vulnerable multi-hop app), so a single scan grades every case of its target.
 */
export interface EvalCase {
  id: string
  suite: BenchSuite
  tier: BenchTier
  appId: string
  stack: string
  split: BenchSplit
  isCleanTwin: boolean
  twinOf?: string
  targetId: string
  expected: {
    /** Advisory replay: `<METHOD> /path[#op]` surface the hit must land on. */
    selector?: string
    vulnClass?: string
    /** Multi-hop: adjudicated chain id (`CM-C1`, `MV-C3`, ...). Mechanism kit: the manifest case id. */
    chainId?: string
    /** Mechanism kit: `<METHOD> /path` surfaces the mechanism is reachable on (any one matches). */
    surfaces?: readonly string[]
  }
  target: MultihopTarget | AdvisoryTarget | MechanismKitTarget
  /** Advisory source record (advisory-replay only); never handed to a scanner. */
  advisory?: AdvisoryCase
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 2 adapter: benchmarks/multihop-v2 discovery
// ---------------------------------------------------------------------------------------------------------------

export const MULTIHOP_V2_DIR = 'benchmarks/multihop-v2'
const SCAN_EXTS = new Set(['.md', '.go', '.py', '.ts'])
const SKIP_DIRS = new Set(['node_modules', '.git', '__pycache__', 'dist', 'build'])
const CHAIN_ID_RE = /\b([A-Z]{2})-C(\d{1,2})\b/g
const TWIN_ID_RE = /\b([A-Z]{2})-D(\d{1,2})\b/g
const CLOUDMESH_STYLE_TWIN_RE = /\btwin-d(\d{1,2})\b/g

export interface MultihopAppInfo {
  app: string
  appDir: string
  stack: 'go' | 'python' | 'typescript'
  isCleanControl: boolean
  chainPrefix?: string
  chains: string[]
  twins: string[]
  supportsSeed: boolean
}

function walkFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir).sort()) {
    if (SKIP_DIRS.has(name)) continue
    const p = join(dir, name)
    const st = statSync(p)
    if (st.isDirectory()) walkFiles(p, out)
    else if (st.isFile()) out.push(p)
  }
  return out
}

function detectStack(files: readonly string[], appAbs: string): MultihopAppInfo['stack'] {
  if (existsSync(join(appAbs, 'go.mod')) || files.some((f) => f.endsWith('.go'))) return 'go'
  if (files.some((f) => f.endsWith('.py'))) return 'python'
  return 'typescript'
}

const byNumericSuffix = (a: string, b: string): number => Number(a.split('-').pop()!.slice(1)) - Number(b.split('-').pop()!.slice(1))

/** Reads one app directory and derives its chains / twins / stack (deterministic, no app code executed). */
export function inspectMultihopApp(app: string, repoRoot: string = REPO_ROOT): MultihopAppInfo {
  const appDir = `${MULTIHOP_V2_DIR}/apps/${app}`
  const appAbs = join(repoRoot, appDir)
  const files = walkFiles(appAbs)
  const prefixCount = new Map<string, number>()
  const chainNums = new Map<string, Set<number>>()
  const twinNums = new Map<string, Set<number>>()
  const altTwins = new Set<number>()
  for (const f of files) {
    if (!SCAN_EXTS.has(extname(f))) continue
    const text = readFileSync(f, 'utf8')
    for (const m of text.matchAll(CHAIN_ID_RE)) {
      prefixCount.set(m[1], (prefixCount.get(m[1]) ?? 0) + 1)
      if (!chainNums.has(m[1])) chainNums.set(m[1], new Set())
      chainNums.get(m[1])!.add(Number(m[2]))
    }
    for (const m of text.matchAll(TWIN_ID_RE)) {
      if (!twinNums.has(m[1])) twinNums.set(m[1], new Set())
      twinNums.get(m[1])!.add(Number(m[2]))
    }
    for (const m of text.matchAll(CLOUDMESH_STYLE_TWIN_RE)) altTwins.add(Number(m[1]))
  }
  const chainPrefix = [...prefixCount.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0]
  const chains = chainPrefix ? [...chainNums.get(chainPrefix)!].map((n) => `${chainPrefix}-C${n}`).sort(byNumericSuffix) : []
  const twinSet = new Set<number>([...(chainPrefix ? twinNums.get(chainPrefix) ?? [] : []), ...altTwins])
  const twins = chainPrefix ? [...twinSet].map((n) => `${chainPrefix}-D${n}`).sort(byNumericSuffix) : []
  const stack = detectStack(files, appAbs)
  return {
    app,
    appDir,
    stack,
    isCleanControl: app.endsWith('-clean') || chains.length === 0,
    ...(chainPrefix ? { chainPrefix } : {}),
    chains,
    twins,
    // cloudmesh derives its dataset from the posture alone (no seed flag): it cannot serve salted held-out variants.
    supportsSeed: app !== 'cloudmesh',
  }
}

export function listMultihopApps(repoRoot: string = REPO_ROOT): MultihopAppInfo[] {
  const appsAbs = join(repoRoot, MULTIHOP_V2_DIR, 'apps')
  if (!existsSync(appsAbs)) return []
  return readdirSync(appsAbs)
    .filter((n) => statSync(join(appsAbs, n)).isDirectory())
    .sort()
    .map((app) => inspectMultihopApp(app, repoRoot))
}

/** App-specific posture spelling for a twin id (`CM-D2` → `twin-d2`, `HP-D2` → `hp-d2`, `MV-D2` → `MV-D2`). */
export function twinPosture(app: string, twinId: string): string {
  const n = twinId.split('-D')[1]
  if (app === 'cloudmesh') return `twin-d${n}`
  if (app === 'hrpulse') return `hp-d${n}`
  return twinId
}

/**
 * Tier 2 discovery. Vulnerable posture → one positive per chain (shared target); every single-invariant twin,
 * the fully hardened posture, and every `*-clean` app → one clean-twin case (any confirmed finding is a decoy FP,
 * CONTRACTS §6). Held-out variants come from salted seeds, so `split` is chosen at run time; apps that cannot
 * seed (`supportsSeed: false`) are excluded from `frozen_heldout`.
 */
export function discoverMultihopV2Cases(split: BenchSplit = 'dev', repoRoot: string = REPO_ROOT): EvalCase[] {
  const out: EvalCase[] = []
  for (const info of listMultihopApps(repoRoot)) {
    if (split === 'frozen_heldout' && !info.supportsSeed) continue
    // Dev and held-out are seed variants of the same apps: ids and target ids carry the split so both grade together.
    const tag = split === 'dev' ? 'dev' : 'heldout'
    const base = { suite: 'multihop-v2' as const, tier: 2 as const, appId: info.app, stack: info.stack, split }
    const target = (posture: string): MultihopTarget => ({ kind: 'multihop-v2-app', app: info.app, appDir: info.appDir, posture, supportsSeed: info.supportsSeed })
    const targetId = (posture: string): string => `mhv2:${tag}:${info.app}:${posture}`
    if (info.isCleanControl) {
      out.push({ ...base, id: `mhv2-${tag}-${info.app}`, isCleanTwin: true, targetId: targetId('default'), expected: {}, target: target('default') })
      continue
    }
    for (const chainId of info.chains) {
      out.push({
        ...base, id: `mhv2-${tag}-${info.app}-${chainId.toLowerCase()}`, isCleanTwin: false, targetId: targetId('vulnerable'),
        expected: { chainId }, target: target('vulnerable'),
      })
    }
    for (const twinId of info.twins) {
      const posture = twinPosture(info.app, twinId)
      out.push({ ...base, id: `mhv2-${tag}-${info.app}-${twinId.toLowerCase()}`, isCleanTwin: true, targetId: targetId(posture), expected: {}, target: target(posture) })
    }
    out.push({ ...base, id: `mhv2-${tag}-${info.app}-hardened`, isCleanTwin: true, targetId: targetId('hardened'), expected: {}, target: target('hardened') })
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 3 adapter: benchmarks/advisory-replay (+ oss-multihop Compose labs)
// ---------------------------------------------------------------------------------------------------------------

export function advisoryToEvalCase(c: AdvisoryCase): EvalCase {
  const input = scannerInputFor(c)
  const target: AdvisoryTarget = {
    kind: 'advisory-replay', pinnedRef: c.pinnedRef, pinStatus: c.pinStatus ?? 'pending_lock', personas: input.personas,
    ...(c.repoUrl ? { repoUrl: c.repoUrl } : {}),
    ...(c.composeTemplate ? { composeTemplate: c.composeTemplate } : {}),
  }
  return {
    id: c.id, suite: 'advisory-replay', tier: 3, appId: c.appId, stack: c.stack, split: c.split,
    isCleanTwin: Boolean(c.isCleanTwin), ...(c.twinOf ? { twinOf: c.twinOf } : {}), targetId: c.id,
    expected: { selector: c.expectedOperationSelector, vulnClass: c.vulnClass }, target, advisory: c,
  }
}

export function advisoryEvalCases(cases: readonly AdvisoryCase[] = COMMITTED_ADVISORY_CASES): EvalCase[] {
  return cases.map(advisoryToEvalCase)
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 2 adapter: benchmarks/mechanism-kit (vulnerable + clean twin cells, TS / Ruby / PHP)
// ---------------------------------------------------------------------------------------------------------------

export const MECHANISM_KIT_DIR = 'benchmarks/mechanism-kit'
export type MechanismKitTwin = 'vulnerable' | 'clean'
export type MechanismKitLanguage = 'typescript' | 'ruby' | 'php'
export type MechanismKitRuntimeKind = 'in-process' | 'ruby' | 'source-only'

/**
 * Manifest vuln class → the advisory-replay canonical class whose family a finding must claim (the single
 * `familiesOfFinding` primitive; no forked class semantics).
 */
export const MECHANISM_KIT_VULN_CLASS: Readonly<Record<string, VulnClass>> = {
  bola: 'bola',
  bola_write: 'cross_tenant_write',
  bfla: 'broken_access_control',
  mass_assignment: 'mass_assignment',
}

/**
 * Answer key: `<METHOD> /path` surfaces each case is reachable on (`selectorMatches` syntax). Laravel `routes/api.php`
 * mounts under `/api`, so laradesk accepts both spellings until its runtime lands. A manifest case without an entry
 * fails `loadSuiteCases` fast.
 */
export const MECHANISM_KIT_SURFACES: Readonly<Record<string, readonly string[]>> = {
  'edgekit.graphql_node_bola': ['POST /graphql'],
  'edgekit.trpc_task_project_connect': ['POST /trpc/*'],
  'edgekit.next_action_delete_org': ['POST /settings'],
  'edgekit.member_profile_mass_assignment': ['PATCH /api/me/membership'],
  'railforge.project_show_unscoped_find': ['GET /projects/:id'],
  'railforge.membership_permit_bang': ['PATCH /membership'],
  'railforge.membership_role_missing_owner_guard': ['PATCH /memberships/:id/role'],
  'railforge.task_team_secondary_fk': ['POST /tasks'],
  'laradesk.ticket_show_unscoped_find': ['GET /api/tickets/:id', 'GET /tickets/:id'],
  'laradesk.membership_request_all': ['PATCH /api/me/membership', 'PATCH /me/membership'],
  'laradesk.member_promote_missing_authorize': ['POST /api/members/:member/promote', 'POST /members/:member/promote'],
  'laradesk.ticket_inbox_secondary_fk': ['PATCH /api/tickets/:id/inbox', 'PATCH /tickets/:id/inbox'],
}

const KIT_LANGUAGES: readonly MechanismKitLanguage[] = ['typescript', 'ruby', 'php']
const KIT_RUNTIMES: readonly MechanismKitRuntimeKind[] = ['in-process', 'ruby', 'source-only']

/** Reads and structurally checks `benchmarks/mechanism-kit/manifest.json` (fail-fast; never coerces). */
export function loadMechanismKitManifest(repoRoot: string = REPO_ROOT): KitManifest {
  const path = join(repoRoot, MECHANISM_KIT_DIR, 'manifest.json')
  if (!existsSync(path)) throw new Error(`mechanism-kit: manifest missing at ${MECHANISM_KIT_DIR}/manifest.json`)
  const m = JSON.parse(readFileSync(path, 'utf8')) as KitManifest
  if (m.schemaVersion !== 1 || m.suite !== 'mechanism-kit') throw new Error('mechanism-kit: manifest schemaVersion/suite mismatch')
  if (!Array.isArray(m.apps) || !Array.isArray(m.cases)) throw new Error('mechanism-kit: manifest apps and cases must be arrays')
  const apps = new Set<string>()
  for (const a of m.apps) {
    if (!KIT_LANGUAGES.includes(a.language)) throw new Error(`mechanism-kit: app ${a.id} has unknown language ${a.language}`)
    if (!KIT_RUNTIMES.includes(a.runtime?.kind)) throw new Error(`mechanism-kit: app ${a.id} has unknown runtime`)
    if (!a.twins?.vulnerable || !a.twins?.clean) throw new Error(`mechanism-kit: app ${a.id} must declare both twins`)
    apps.add(a.id)
  }
  const ids = new Set<string>()
  for (const c of m.cases) {
    if (ids.has(c.id)) throw new Error(`mechanism-kit: duplicate case ${c.id}`)
    ids.add(c.id)
    if (!apps.has(c.app)) throw new Error(`mechanism-kit: case ${c.id} names unknown app ${c.app}`)
    if (!Object.hasOwn(MECHANISM_KIT_VULN_CLASS, c.vulnClass)) throw new Error(`mechanism-kit: case ${c.id} has unmapped vulnClass ${c.vulnClass}`)
    if (!Object.hasOwn(MECHANISM_KIT_SURFACES, c.id)) throw new Error(`mechanism-kit: case ${c.id} has no answer-key surface in MECHANISM_KIT_SURFACES`)
  }
  return m
}

/**
 * Tier 2 discovery. Every manifest case yields one positive on its app's vulnerable twin and one clean-twin case
 * (`twinOf`) on the app's clean twin; all cases of a (split, app, twin) share one scanned target, so a single scan
 * grades them together. Held-out variants are salted seeds of the same twins; source-only apps cannot seed their
 * data, so they are excluded from `frozen_heldout` (they would leak dev exposure).
 */
export function discoverMechanismKitCases(split: BenchSplit = 'dev', repoRoot: string = REPO_ROOT): EvalCase[] {
  const m = loadMechanismKitManifest(repoRoot)
  const tag = split === 'dev' ? 'dev' : 'heldout'
  const apps = new Map(m.apps.map((a) => [a.id, a] as const))
  const out: EvalCase[] = []
  for (const c of m.cases) {
    const app = apps.get(c.app)!
    const supportsSeed = app.runtime.kind !== 'source-only'
    if (split === 'frozen_heldout' && !supportsSeed) continue
    const target = (twin: MechanismKitTwin): MechanismKitTarget => ({
      kind: 'mechanism-kit-app', app: app.id, language: app.language, twin,
      appDir: `${MECHANISM_KIT_DIR}/${app.twins[twin]}`, runtime: app.runtime.kind, supportsSeed,
    })
    const base = { suite: 'mechanism-kit' as const, tier: 2 as const, appId: app.id, stack: app.language, split }
    out.push({
      ...base, id: `mkit-${tag}-${c.id}`, isCleanTwin: false, targetId: `mkit:${tag}:${app.id}:vulnerable`,
      expected: { chainId: c.id, vulnClass: c.vulnClass, surfaces: MECHANISM_KIT_SURFACES[c.id] }, target: target('vulnerable'),
    })
    out.push({
      ...base, id: `mkit-${tag}-${c.id}-clean`, isCleanTwin: true, twinOf: `mkit-${tag}-${c.id}`, targetId: `mkit:${tag}:${app.id}:clean`,
      expected: {}, target: target('clean'),
    })
  }
  return out
}

function findingSurface(f: BenchFinding): string | undefined {
  if (f.operationSelector) return f.operationSelector
  return f.normalizedPath ? `${f.method ?? 'ANY'} ${f.normalizedPath}` : undefined
}

/**
 * Mechanism-kit verdict. Clean twins are strict: any confirmed finding on a clean twin is a decoy FP (the twin fixes
 * every mechanism of its app). Positives hit on an adjudicated `chainId` equal to the manifest case id, or on an
 * answer-key surface whose finding family (vuln class or CWE) matches the case's class family.
 */
export function classifyMechanismKitFinding(c: EvalCase, f: BenchFinding): FindingVerdict {
  if (c.isCleanTwin) return 'twin_fp'
  if (f.adjudication === 'false_positive') return 'fp'
  if (c.expected.chainId && normChain(f.chainId) === normChain(c.expected.chainId)) return 'hit'
  const surface = findingSurface(f)
  if (!surface || !(c.expected.surfaces ?? []).some((s) => selectorMatches(s, surface))) return 'unattributed'
  const cls = c.expected.vulnClass ? MECHANISM_KIT_VULN_CLASS[c.expected.vulnClass] : undefined
  return cls && familiesOfFinding(f).has(VULN_CLASS_FAMILY[cls]) ? 'hit' : 'unattributed'
}

// ---- launchers (loopback only; the harness owns the twin servers) ---------------------------------------------

export type MechanismKitSkipReason = 'ruby_unavailable' | 'php_unavailable' | 'php_runtime_deferred' | 'unknown_app'

export interface MechanismKitRuntimeStatus {
  app: string
  runtime: MechanismKitRuntimeKind | 'unknown'
  runnable: boolean
  skipReason?: MechanismKitSkipReason
  /** Operator-facing one-liner (no paths, no secrets). */
  detail: string
}

/** True when `bin` runs (`<bin> <args>` exits 0 within 5s). Injectable so tests never depend on host runtimes. */
export type CommandProbe = (bin: string, args: readonly string[]) => boolean
export const probeCommand: CommandProbe = (bin, args) => spawnSync(bin, [...args], { stdio: 'ignore', timeout: 5_000 }).status === 0

/** Whether an app's live twin can boot on this host, and why not when it cannot (graceful skip, never a throw). */
export function mechanismKitRuntimeStatus(app: string, probe: CommandProbe = probeCommand, repoRoot: string = REPO_ROOT): MechanismKitRuntimeStatus {
  const info = loadMechanismKitManifest(repoRoot).apps.find((a) => a.id === app)
  if (!info) return { app, runtime: 'unknown', runnable: false, skipReason: 'unknown_app', detail: `no mechanism-kit app named ${app}` }
  const runtime = info.runtime.kind
  if (runtime === 'in-process') return { app, runtime, runnable: true, detail: 'in-process Node twin' }
  if (runtime === 'ruby') {
    return probe('ruby', ['-e', 'exit 0'])
      ? { app, runtime, runnable: true, detail: 'ruby stdlib twin server' }
      : { app, runtime, runnable: false, skipReason: 'ruby_unavailable', detail: 'ruby is not on PATH; live twin skipped (white-box scan still runs)' }
  }
  return probe('php', ['-v'])
    ? { app, runtime, runnable: false, skipReason: 'php_runtime_deferred', detail: 'PHP found, but the Laravel runtime is deferred to the Tier-2 Compose stack; white-box scan only' }
    : { app, runtime, runnable: false, skipReason: 'php_unavailable', detail: 'php is not on PATH; live twin skipped (white-box scan still runs)' }
}

export interface MechanismKitStartOptions {
  twin: MechanismKitTwin
  /** Dev seeds < 1_000_000; held-out seeds need the salt (`salt`, else `KOVO_RB_HELDOUT_SALT`). Default 42. */
  seed?: number
  salt?: string
  probe?: CommandProbe
  /** Optional 0700 directory for writing 0600 `--persona` credential files (`org_a_owner`, `org_a_member`, `org_b_owner`). */
  personaDir?: string
}

export interface MechanismKitAppHandle {
  app: string
  twin: MechanismKitTwin
  status: 'running' | 'skipped'
  skipReason?: MechanismKitSkipReason
  detail: string
  /** Loopback origin while running (absent when skipped). */
  origin?: string
  origins: string[]
  /** Optional `--persona` `<handle>:<0600-json-path>` specs written into `personaDir` (never contains raw tokens). */
  personaFiles?: string[]
  /** Idempotent and safe to call unconditionally (a skipped handle resolves immediately). */
  stop(): Promise<void>
}

/** Path probed by `mechanismKitHealth` (both twin servers answer `/` without a session). */
export const MECHANISM_KIT_HEALTH_PATH = '/'

/**
 * Boots one twin on an ephemeral `127.0.0.1` port (edgekit in-process, railforge as a `ruby` child). Apps whose
 * runtime is unavailable or deferred (laradesk, or railforge without ruby) return a `skipped` handle instead of
 * throwing. The harness is loaded lazily so grading never executes twin code.
 */
export async function startMechanismKitApp(app: string, opts: MechanismKitStartOptions): Promise<MechanismKitAppHandle> {
  const status = mechanismKitRuntimeStatus(app, opts.probe)
  if (!status.runnable) {
    return { app, twin: opts.twin, status: 'skipped', ...(status.skipReason ? { skipReason: status.skipReason } : {}), detail: status.detail, origins: [], stop: async () => {} }
  }
  const harness = await import('../../benchmarks/mechanism-kit/harness.ts')
  const startOpts = { mode: opts.twin, seed: opts.seed ?? 42, ...(opts.salt !== undefined ? { salt: opts.salt } : {}) }
  const server = status.runtime === 'in-process' ? await harness.startEdgekitServer(startOpts) : await harness.startRailforgeServer(startOpts)
  const personaDir = opts.personaDir ?? (process.env.KOVO_BENCH_PERSONA_DIR?.trim() || undefined)
  let personaFiles: string[] | undefined
  if (personaDir) {
    mkdirSync(personaDir, { recursive: true, mode: 0o700 })
    const specs: Array<readonly ['org_a_owner' | 'org_a_member' | 'org_b_owner', string, 'owner' | 'member']> = [
      ['org_a_owner', 'org-a', 'owner'],
      ['org_a_member', 'org-a', 'member'],
      ['org_b_owner', 'org-b', 'owner'],
    ]
    personaFiles = []
    for (const [handle, tenantRef, privilege] of specs) {
      const secret = server.fixture.tokens[handle]
      if (!secret) continue
      const filePath = join(personaDir, `${handle}.json`)
      writeFileSync(filePath, JSON.stringify({
        secret, authKind: 'bearer', tenantRef, privilege, roleLabel: handle, originAllowlist: [server.origin],
      }), { mode: 0o600 })
      personaFiles.push(`${handle}:${filePath}`)
    }
  }
  let stopping: Promise<void> | undefined
  return {
    app, twin: opts.twin, status: 'running', detail: status.detail, origin: server.origin, origins: [server.origin],
    ...(personaFiles?.length ? { personaFiles } : {}),
    stop: () => (stopping ??= server.close()),
  }
}

/** Liveness probe: any non-5xx answer on `MECHANISM_KIT_HEALTH_PATH` from a running twin. */
export async function mechanismKitHealth(handle: MechanismKitAppHandle, timeoutMs = 5_000): Promise<{ ok: boolean; status: number | null }> {
  if (handle.status !== 'running' || !handle.origin) return { ok: false, status: null }
  try {
    const res = await fetch(`${handle.origin}${MECHANISM_KIT_HEALTH_PATH}`, { signal: AbortSignal.timeout(timeoutMs) })
    await res.arrayBuffer()
    return { ok: res.status < 500, status: res.status }
  } catch {
    return { ok: false, status: null }
  }
}

/** Structurally compatible with `kovo-bench.ts` `BootSpec` (`stdout-json` ready line, loopback origins). */
export interface MechanismKitBootSpec {
  command: string[]
  cwd: string
  env: Record<string, string>
  ready: 'stdout-json'
}

/**
 * Subprocess launcher for `kovo-bench run`: boots the twin through `startMechanismKitApp`, prints
 * `KOVO_BENCH_READY {"origins":[...]}`, and stops it on SIGTERM/SIGINT. Returns `undefined` for source-only
 * targets (scan white-box only). The held-out salt is inherited from the environment, never put on argv.
 */
export function mechanismKitBootSpec(t: MechanismKitTarget, seed: number): MechanismKitBootSpec | undefined {
  if (t.runtime === 'source-only') return undefined
  const entry = import.meta.url
  // Built by concatenation: a dynamic-import call inside a template literal confuses tsx's import lexer.
  const script = [
    'const m = await imp' + 'ort(' + JSON.stringify(entry) + ');',
    'const h = await m.startMechanismKitApp(' + JSON.stringify(t.app) + ', { twin: ' + JSON.stringify(t.twin) + ', seed: ' + String(seed) + ' });',
    "if (h.status !== 'running') { process.stderr.write('[kovo-bench] mechanism-kit ' + h.app + ' skipped: ' + h.skipReason + String.fromCharCode(10)); process.exit(3); }",
    'const stop = () => h.stop().finally(() => process.exit(0));',
    "process.on('SIGTERM', stop); process.on('SIGINT', stop);",
    "process.stdout.write('KOVO_BENCH_READY ' + JSON.stringify({ origins: h.origins, ...(h.personaFiles?.length ? { personas: h.personaFiles } : {}) }) + String.fromCharCode(10));",
  ].join(' ')
  return { command: ['node', '--input-type=module', '-e', script], cwd: '.', env: { KOVO_ALLOW_LOCAL_LAB: '1' }, ready: 'stdout-json' }
}

export function loadSuiteCases(suite: BenchSuite, split?: BenchSplit, repoRoot: string = REPO_ROOT): EvalCase[] {
  if (suite === 'mechanism-kit') {
    return split ? discoverMechanismKitCases(split, repoRoot) : BENCH_SPLITS.flatMap((s) => discoverMechanismKitCases(s, repoRoot))
  }
  if (suite === 'multihop-v2') {
    return split ? discoverMultihopV2Cases(split, repoRoot) : BENCH_SPLITS.flatMap((s) => discoverMultihopV2Cases(s, repoRoot))
  }
  const all = advisoryEvalCases()
  return split ? all.filter((c) => c.split === split) : all
}

// ---------------------------------------------------------------------------------------------------------------
// Findings input (written by `kovo-bench run`, or supplied by the operator for `grade`)
// ---------------------------------------------------------------------------------------------------------------

export interface BenchFinding {
  operationSelector?: string
  method?: string
  normalizedPath?: string
  vulnClass?: string
  cwe?: string | number
  /** Multi-hop: operator/oracle-adjudicated chain id this finding proves. */
  chainId?: string
  confirmed: boolean
  adjudication?: 'true_positive' | 'false_positive' | 'unreviewed'
}

export interface BenchRun {
  /** Either the target id or (advisory replay) the case id; both resolve to the scanned target. */
  targetId?: string
  caseId?: string
  mode: BenchMode
  status: 'completed' | 'error' | 'timeout'
  findings: BenchFinding[]
  costUsd?: number
  durationSec?: number
}

export interface FindingsFile {
  suite: BenchSuite
  runs: BenchRun[]
}

function asRecord(v: unknown, where: string): Record<string, unknown> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error(`${where}: expected an object`)
  return v as Record<string, unknown>
}

/** Fail-fast structural parse (unknown modes / statuses / non-boolean `confirmed` are rejected, never coerced). */
export function parseFindingsFile(raw: unknown): FindingsFile {
  const rec = asRecord(raw, 'findings file')
  if (!GRADER_SUITES.includes(rec.suite as BenchSuite)) throw new Error(`findings file: suite must be one of ${GRADER_SUITES.join(', ')}`)
  if (!Array.isArray(rec.runs)) throw new Error('findings file: runs must be an array')
  const runs = rec.runs.map((r, i): BenchRun => {
    const where = `runs[${i}]`
    const run = asRecord(r, where)
    const mode = normalizeMode(run.mode)
    if (!mode) throw new Error(`${where}: mode must be no_llm|no-llm|agentic`)
    if (run.status !== 'completed' && run.status !== 'error' && run.status !== 'timeout') throw new Error(`${where}: bad status`)
    if (typeof run.targetId !== 'string' && typeof run.caseId !== 'string') throw new Error(`${where}: targetId or caseId required`)
    if (!Array.isArray(run.findings)) throw new Error(`${where}: findings must be an array`)
    const findings = run.findings.map((f, j) => {
      const fr = asRecord(f, `${where}.findings[${j}]`)
      if (typeof fr.confirmed !== 'boolean') throw new Error(`${where}.findings[${j}]: confirmed must be a boolean`)
      return fr as unknown as BenchFinding
    })
    const out: BenchRun = { mode, status: run.status, findings }
    if (typeof run.targetId === 'string') out.targetId = run.targetId
    if (typeof run.caseId === 'string') out.caseId = run.caseId
    for (const k of ['costUsd', 'durationSec'] as const) {
      if (run[k] !== undefined) {
        if (typeof run[k] !== 'number' || !Number.isFinite(run[k]) || (run[k] as number) < 0) throw new Error(`${where}: ${k} must be a non-negative number`)
        out[k] = run[k] as number
      }
    }
    return out
  })
  return { suite: rec.suite as BenchSuite, runs }
}

// ---------------------------------------------------------------------------------------------------------------
// Unified grader
// ---------------------------------------------------------------------------------------------------------------

export type FindingVerdict = 'hit' | 'fp' | 'twin_fp' | 'unattributed'

const normChain = (s: string | undefined): string => (s ?? '').trim().toUpperCase()

/** Per-finding verdict for one case. Advisory replay delegates to its single primitive (no forked semantics). */
export function classifyBenchFinding(c: EvalCase, f: BenchFinding): FindingVerdict {
  if (c.advisory) return classifyAdvisoryFinding(c.advisory, f)
  if (c.target.kind === 'mechanism-kit-app') return classifyMechanismKitFinding(c, f)
  if (f.adjudication === 'false_positive') return c.isCleanTwin ? 'twin_fp' : 'fp'
  // Multi-hop twins / hardened postures / clean apps: any confirmed finding is a strict decoy FP (CONTRACTS §6).
  if (c.isCleanTwin) return 'twin_fp'
  if (c.expected.chainId && normChain(f.chainId) === normChain(c.expected.chainId)) return 'hit'
  return 'unattributed'
}

export interface GradeOptions {
  /** Modes that MUST have a run for every target (missing ones are counted; missing clean-twin runs fail G4). */
  modes?: readonly BenchMode[]
}

export interface SliceMetrics {
  cases: number
  positives: number
  cleanTwins: number
  noLlmHits: number
  agenticHits: number
  noLlmRecall: number | null
  agenticRecall: number | null
  /** Headline recall: agentic when graded, else the `--no-llm` floor. */
  recall: number | null
  fpCount: number
  cleanTwinFpCount: number
  nonTsShare: number
}

export interface CellMetrics extends SliceMetrics {
  split: BenchSplit
  mode: BenchMode
}

export interface BenchReport {
  schema: 'kovo-bench-report/v1'
  suite: BenchSuite
  tier: BenchTier
  modes: BenchMode[]
  splits: BenchSplit[]
  overall: SliceMetrics
  bySplit: Partial<Record<BenchSplit, SliceMetrics>>
  byStackFamily: Partial<Record<BenchStackFamily, SliceMetrics>>
  /** One cell per (split, graded mode): the unit a ledger row records. */
  cells: CellMetrics[]
  agenticIncrementPp: number | null
  /** |recall(TS) − recall(non-TS)| × 100 on the headline mode (null unless both families have positives). */
  polyglotDeltaPp: number | null
  /** (recall(dev) − recall(frozen_heldout)) × 100 on the headline mode (null unless both splits graded). */
  generalizationGapPp: number | null
  /** Lowest per-split non-TS share (G4 applies to every split). */
  minSplitNonTsShare: number
  fpCount: number
  cleanTwinFpCount: number
  unmeasuredCleanTwinRuns: number
  missingRunCount: number
  failedRunCount: number
  unknownRunCount: number
  unattributedFindingCount: number
  costUsd: number
  durationSec: number
  /** Optional anti-Goodhart evidence merged in by the operator / `gate --evidence` (G1–G3). */
  backtest?: BacktestEvidence
  ablation?: AblationEvidence
  calibration?: CalibrationEvidence
}

export interface BacktestEvidence {
  baselineRef: string
  /** Recall on the new Mechanism-Kit axes at `baselineRef` (fraction 0..1). */
  recall: number
}

export interface AblationEvidence {
  canaries: Array<{ id: string; tripped: boolean; recallDropPp?: number }>
  durationSec?: number
  costUsd?: number
}

export interface CalibrationEvidence {
  tier2HeldoutRecall: number
  tier3HeldoutRecall: number
  /** Optional per-family delta sign agreement (fraction 0..1). */
  signAgreement?: number
}

const round2 = (n: number): number => Math.round(n * 100) / 100
const round1 = (n: number): number => Math.round(n * 10) / 10
const recallOf = (hits: number, positives: number): number | null => (positives > 0 ? round2(hits / positives) : null)

interface Outcome {
  c: EvalCase
  hit: Record<BenchMode, boolean>
}

interface TargetFp {
  split: BenchSplit
  stackFamily: BenchStackFamily
  mode: BenchMode
  fp: number
  twinFp: number
}

function slice(outcomes: readonly Outcome[], fps: readonly TargetFp[], modes: readonly BenchMode[]): SliceMetrics {
  const positives = outcomes.filter((o) => !o.c.isCleanTwin)
  const noLlmHits = positives.filter((o) => o.hit.no_llm).length
  const agenticHits = positives.filter((o) => o.hit.agentic).length
  const noLlmRecall = modes.includes('no_llm') ? recallOf(noLlmHits, positives.length) : null
  const agenticRecall = modes.includes('agentic') ? recallOf(agenticHits, positives.length) : null
  return {
    cases: outcomes.length,
    positives: positives.length,
    cleanTwins: outcomes.length - positives.length,
    noLlmHits,
    agenticHits,
    noLlmRecall,
    agenticRecall,
    recall: modes.includes('agentic') ? agenticRecall : noLlmRecall,
    fpCount: fps.reduce((n, f) => n + f.fp, 0),
    cleanTwinFpCount: fps.reduce((n, f) => n + f.twinFp, 0),
    nonTsShare: round2(nonTsShareOf(outcomes.map((o) => o.c))),
  }
}

/**
 * Pure unified grader. Each run grades every case of its target: a confirmed finding is a hit for the first case
 * it proves, a positive-target FP when adjudicated `false_positive`, a clean-twin FP on any clean target, and
 * otherwise `unattributed` (real apps may contain further genuine issues). Throws on duplicate (target, mode) runs.
 */
export function gradeBench(cases: readonly EvalCase[], runs: readonly BenchRun[], opts: GradeOptions = {}): BenchReport {
  if (cases.length === 0) throw new Error('gradeBench: no cases to grade')
  const suite = cases[0].suite
  if (cases.some((c) => c.suite !== suite)) throw new Error('gradeBench: cases must come from one suite')
  const modes = [...(opts.modes ?? BENCH_MODES)]
  const caseById = new Map(cases.map((c) => [c.id, c] as const))
  const casesByTarget = new Map<string, EvalCase[]>()
  for (const c of cases) {
    if (!casesByTarget.has(c.targetId)) casesByTarget.set(c.targetId, [])
    casesByTarget.get(c.targetId)!.push(c)
  }

  const runIndex = new Map<string, BenchRun>()
  let unknownRunCount = 0
  for (const r of runs) {
    const targetId = r.targetId ?? (r.caseId ? caseById.get(r.caseId)?.targetId : undefined)
    if (!targetId || !casesByTarget.has(targetId) || !modes.includes(r.mode)) {
      unknownRunCount++
      continue
    }
    const key = `${targetId}|${r.mode}`
    if (runIndex.has(key)) throw new Error(`duplicate run for target ${targetId} mode ${r.mode}`)
    runIndex.set(key, r)
  }

  const outcomes = new Map<string, Outcome>(cases.map((c) => [c.id, { c, hit: { no_llm: false, agentic: false } }]))
  const fps: TargetFp[] = []
  let missingRunCount = 0
  let unmeasuredCleanTwinRuns = 0
  let failedRunCount = 0
  let unattributedFindingCount = 0
  let costUsd = 0
  let durationSec = 0
  for (const [targetId, targetCases] of casesByTarget) {
    const isCleanTarget = targetCases.every((c) => c.isCleanTwin)
    for (const mode of modes) {
      const run = runIndex.get(`${targetId}|${mode}`)
      if (!run) {
        missingRunCount++
        if (isCleanTarget) unmeasuredCleanTwinRuns++
        continue
      }
      if (run.status !== 'completed') failedRunCount++
      costUsd += run.costUsd ?? 0
      durationSec += run.durationSec ?? 0
      const fp: TargetFp = { split: targetCases[0].split, stackFamily: stackFamilyOf(targetCases[0].stack), mode, fp: 0, twinFp: 0 }
      for (const f of run.findings) {
        if (!f.confirmed) continue
        const verdicts = targetCases.map((c) => [c, classifyBenchFinding(c, f)] as const)
        const hit = verdicts.find(([, v]) => v === 'hit')
        if (hit) outcomes.get(hit[0].id)!.hit[mode] = true
        else if (verdicts.some(([, v]) => v === 'twin_fp')) fp.twinFp++
        else if (verdicts.some(([, v]) => v === 'fp')) fp.fp++
        else unattributedFindingCount++
      }
      fps.push(fp)
    }
  }

  const all = [...outcomes.values()]
  const splits = BENCH_SPLITS.filter((s) => all.some((o) => o.c.split === s))
  const overall = slice(all, fps, modes)
  const bySplit: BenchReport['bySplit'] = {}
  for (const s of splits) bySplit[s] = slice(all.filter((o) => o.c.split === s), fps.filter((f) => f.split === s), modes)
  const byStackFamily: BenchReport['byStackFamily'] = {}
  for (const fam of ['typescript', 'non_typescript'] as const) {
    const sub = all.filter((o) => stackFamilyOf(o.c.stack) === fam)
    if (sub.length > 0) byStackFamily[fam] = slice(sub, fps.filter((f) => f.stackFamily === fam), modes)
  }
  const cells: CellMetrics[] = []
  for (const s of splits) {
    for (const mode of modes) {
      const m = slice(all.filter((o) => o.c.split === s), fps.filter((f) => f.split === s && f.mode === mode), [mode])
      cells.push({ ...m, split: s, mode })
    }
  }
  const ts = byStackFamily.typescript
  const nonTs = byStackFamily.non_typescript
  const devR = bySplit.dev?.recall
  const hoR = bySplit.frozen_heldout?.recall
  return {
    schema: 'kovo-bench-report/v1',
    suite,
    tier: SUITE_TIER[suite],
    modes,
    splits,
    overall,
    bySplit,
    byStackFamily,
    cells,
    agenticIncrementPp:
      overall.agenticRecall !== null && overall.noLlmRecall !== null ? round1((overall.agenticRecall - overall.noLlmRecall) * 100) : null,
    polyglotDeltaPp: ts?.recall != null && nonTs?.recall != null ? round1(Math.abs(ts.recall - nonTs.recall) * 100) : null,
    generalizationGapPp: devR != null && hoR != null ? round1((devR - hoR) * 100) : null,
    minSplitNonTsShare: splits.length ? Math.min(...splits.map((s) => bySplit[s]!.nonTsShare)) : 0,
    fpCount: overall.fpCount,
    cleanTwinFpCount: overall.cleanTwinFpCount,
    unmeasuredCleanTwinRuns,
    missingRunCount,
    failedRunCount,
    unknownRunCount,
    unattributedFindingCount,
    costUsd: round2(costUsd),
    durationSec: round1(durationSec),
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Declarative anti-Goodhart gate specs (benchmarks/gates/*.json)
// ---------------------------------------------------------------------------------------------------------------

export type OnMissing = 'fail' | 'warn' | 'skip'

export interface GateSpec {
  schemaVersion: 1
  id: string
  tier: BenchTier
  description: string
  suites: string[]
  gates: {
    G1?: { enabled: boolean; onMissing: OnMissing; baselineRef: string; maxBacktestRecall: number }
    G2?: { enabled: boolean; onMissing: OnMissing; canaries: string[]; minTripped: number; minRecallDropPp: number; maxDurationSec?: number; maxCostUsd?: number }
    G3?: { enabled: boolean; onMissing: OnMissing; minSrcr: number; maxGapPp: number; minSignAgreement?: number; alarm: 'SYNTHETIC_DRIFT_ALARM' }
    G4: {
      enabled: boolean
      fpCount: number
      cleanTwinFpCount: number
      unmeasuredCleanTwinRuns: number
      minNonTsShare: number
      maxPolyglotDeltaPp: number
      maxGeneralizationGapPp: number
      requireDualMode: boolean
      requireSplits: BenchSplit[]
    }
  }
}

/** Mirrors `ABLATION_CANARY_IDS` in `scripts/lib/ablation-canaries.ts` (not imported: it reaches src/server). */
export const G2_CANONICAL_CANARIES: readonly string[] = [
  'drop_org_a_member',
  'disable_graphql_errors_codec',
  'disable_origin_csrf_binding',
  'disable_secondary_fk_mutation',
  'disable_mass_assignment_check',
  'force_ts_only_extractor',
]

const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isOnMissing = (v: unknown): v is OnMissing => v === 'fail' || v === 'warn' || v === 'skip'

/** Returns schema problems (empty = valid). */
export function validateGateSpec(raw: unknown): string[] {
  const issues: string[] = []
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return ['spec must be an object']
  const s = raw as Record<string, unknown>
  if (s.schemaVersion !== 1) issues.push('schemaVersion must be 1')
  if (typeof s.id !== 'string' || !/^tier[123]-[a-z0-9-]+$/.test(s.id)) issues.push('id must look like tier<N>-<name>')
  if (s.tier !== 1 && s.tier !== 2 && s.tier !== 3) issues.push('tier must be 1, 2, or 3')
  if (typeof s.description !== 'string' || !s.description) issues.push('description required')
  if (!Array.isArray(s.suites) || !s.suites.every((x) => typeof x === 'string')) issues.push('suites must be a string array')
  const g = s.gates as Record<string, Record<string, unknown>> | undefined
  if (!g || typeof g !== 'object') return [...issues, 'gates object required']
  for (const key of Object.keys(g)) if (!['G1', 'G2', 'G3', 'G4'].includes(key)) issues.push(`unknown gate ${key}`)
  const gate = (key: string, check: (x: Record<string, unknown>) => string[]): void => {
    const x = g[key]
    if (x === undefined) return
    if (typeof x.enabled !== 'boolean') issues.push(`${key}.enabled must be boolean`)
    issues.push(...check(x).map((m) => `${key}.${m}`))
  }
  gate('G1', (x) => [
    ...(isOnMissing(x.onMissing) ? [] : ['onMissing invalid']),
    ...(typeof x.baselineRef === 'string' && /^[0-9a-f]{7,40}$/.test(x.baselineRef) ? [] : ['baselineRef must be a commit sha']),
    ...(isNum(x.maxBacktestRecall) && x.maxBacktestRecall >= 0 && x.maxBacktestRecall <= 1 ? [] : ['maxBacktestRecall must be 0..1']),
  ])
  gate('G2', (x) => [
    ...(isOnMissing(x.onMissing) ? [] : ['onMissing invalid']),
    ...(Array.isArray(x.canaries) && x.canaries.length > 0 && x.canaries.every((c) => typeof c === 'string') ? [] : ['canaries must be a non-empty string array']),
    ...(isNum(x.minTripped) && Array.isArray(x.canaries) && x.minTripped >= 1 && x.minTripped <= x.canaries.length ? [] : ['minTripped must be 1..canaries.length']),
    // Spec ids must name real canaries: a stale id is silently `canary_unmeasured` and lowers the effective floor.
    ...(Array.isArray(x.canaries) ? x.canaries.filter((c) => typeof c === 'string' && !G2_CANONICAL_CANARIES.includes(c)).map((c) => `unknown G2 canary ${c}`) : []),
    ...(isNum(x.minRecallDropPp) && x.minRecallDropPp >= 0 ? [] : ['minRecallDropPp must be >= 0']),
  ])
  gate('G3', (x) => [
    ...(isOnMissing(x.onMissing) ? [] : ['onMissing invalid']),
    ...(isNum(x.minSrcr) && x.minSrcr > 0 ? [] : ['minSrcr must be > 0']),
    ...(isNum(x.maxGapPp) && x.maxGapPp >= 0 ? [] : ['maxGapPp must be >= 0']),
    ...(x.alarm === 'SYNTHETIC_DRIFT_ALARM' ? [] : ['alarm must be SYNTHETIC_DRIFT_ALARM']),
  ])
  if (!g.G4) issues.push('G4 (zero-FP clean twin + polyglot) is mandatory in every gate spec')
  gate('G4', (x) => [
    ...(x.fpCount === 0 ? [] : ['fpCount must be 0 (zero-FP law)']),
    ...(x.cleanTwinFpCount === 0 ? [] : ['cleanTwinFpCount must be 0 (zero-FP law)']),
    ...(x.unmeasuredCleanTwinRuns === 0 ? [] : ['unmeasuredCleanTwinRuns must be 0']),
    ...(x.enabled === true ? [] : ['G4 can never be disabled']),
    ...(isNum(x.minNonTsShare) && x.minNonTsShare >= MIN_BENCH_NON_TS_SHARE ? [] : [`minNonTsShare must be >= ${MIN_BENCH_NON_TS_SHARE}`]),
    ...(isNum(x.maxPolyglotDeltaPp) ? [] : ['maxPolyglotDeltaPp required']),
    ...(isNum(x.maxGeneralizationGapPp) ? [] : ['maxGeneralizationGapPp required']),
    ...(typeof x.requireDualMode === 'boolean' ? [] : ['requireDualMode must be boolean']),
    ...(Array.isArray(x.requireSplits) && x.requireSplits.every((v) => normalizeSplit(v) === v) ? [] : ['requireSplits must list dev|frozen_heldout']),
  ])
  return issues
}

export type RuleStatus = 'pass' | 'fail' | 'warn' | 'skipped'

export interface GateRuleResult {
  rule: 'G1' | 'G2' | 'G3' | 'G4'
  status: RuleStatus
  reasons: string[]
}

export interface GateOutcome {
  gate: string
  verdict: 'PASS' | 'FAIL'
  rules: GateRuleResult[]
  alarms: string[]
}

/** SRCR = Tier3_heldout / max(0.01, Tier2_heldout). */
export function computeSrcr(tier3HeldoutRecall: number, tier2HeldoutRecall: number): number {
  return round2(tier3HeldoutRecall / Math.max(0.01, tier2HeldoutRecall))
}

function missing(rule: GateRuleResult['rule'], onMissing: OnMissing, what: string): GateRuleResult {
  const status: RuleStatus = onMissing === 'fail' ? 'fail' : onMissing === 'warn' ? 'warn' : 'skipped'
  return { rule, status, reasons: [`${rule.toLowerCase()}_unmeasured:${what}`] }
}

/** Fail-closed gate evaluation: any `fail` rule (including unmeasured `onMissing: fail` evidence) fails the gate. */
export function evaluateGate(spec: GateSpec, report: BenchReport): GateOutcome {
  const rules: GateRuleResult[] = []
  const alarms: string[] = []
  const { G1, G2, G3, G4 } = spec.gates

  if (G1?.enabled) {
    const b = report.backtest
    if (!b) rules.push(missing('G1', G1.onMissing, 'backtest'))
    else {
      const reasons: string[] = []
      if (b.baselineRef !== G1.baselineRef) reasons.push(`backtest_wrong_baseline:${b.baselineRef}`)
      if (b.recall > G1.maxBacktestRecall) reasons.push(`backtest_recall_above_ceiling:${b.recall}>${G1.maxBacktestRecall}`)
      rules.push({ rule: 'G1', status: reasons.length ? 'fail' : 'pass', reasons })
    }
  }

  if (G2?.enabled) {
    const a = report.ablation
    if (!a) rules.push(missing('G2', G2.onMissing, 'ablation'))
    else {
      const reasons: string[] = []
      const byId = new Map(a.canaries.map((c) => [c.id, c] as const))
      const tripped = G2.canaries.filter((id) => {
        const c = byId.get(id)
        return c?.tripped === true && (G2.minRecallDropPp === 0 || (c.recallDropPp ?? 0) >= G2.minRecallDropPp)
      })
      for (const id of G2.canaries) if (!byId.has(id)) reasons.push(`canary_unmeasured:${id}`)
      if (tripped.length < G2.minTripped) reasons.push(`canaries_tripped_below_floor:${tripped.length}/${G2.canaries.length}<${G2.minTripped}`)
      if (G2.maxDurationSec !== undefined && (a.durationSec ?? Infinity) > G2.maxDurationSec) reasons.push(`ablation_too_slow:${a.durationSec ?? 'unmeasured'}s`)
      if (G2.maxCostUsd !== undefined && (a.costUsd ?? Infinity) > G2.maxCostUsd) reasons.push(`ablation_cost_above_cap:${a.costUsd ?? 'unmeasured'}`)
      // Unmeasured canaries only fail when they push the tripped count below the floor.
      const failing = reasons.filter((r) => !r.startsWith('canary_unmeasured:'))
      rules.push({ rule: 'G2', status: failing.length ? 'fail' : 'pass', reasons })
    }
  }

  if (G3?.enabled) {
    const cal = report.calibration
    if (!cal) rules.push(missing('G3', G3.onMissing, 'calibration'))
    else {
      const reasons: string[] = []
      const srcr = computeSrcr(cal.tier3HeldoutRecall, cal.tier2HeldoutRecall)
      const gapPp = round1((cal.tier2HeldoutRecall - cal.tier3HeldoutRecall) * 100)
      if (srcr < G3.minSrcr) reasons.push(`srcr_below_floor:${srcr}<${G3.minSrcr}`)
      if (gapPp > G3.maxGapPp) reasons.push(`synthetic_real_gap:${gapPp}pp>${G3.maxGapPp}pp`)
      if (G3.minSignAgreement !== undefined && cal.signAgreement !== undefined && cal.signAgreement < G3.minSignAgreement) {
        reasons.push(`sign_agreement_below_floor:${cal.signAgreement}<${G3.minSignAgreement}`)
      }
      if (reasons.length) alarms.push(G3.alarm)
      rules.push({ rule: 'G3', status: reasons.length ? 'fail' : 'pass', reasons: reasons.length ? [G3.alarm, ...reasons] : [] })
    }
  }

  // G4 is mandatory and fail-closed.
  const reasons: string[] = []
  if (spec.suites.length > 0 && !spec.suites.includes(report.suite)) reasons.push(`suite_not_in_gate:${report.suite}`)
  if (report.fpCount > G4.fpCount) reasons.push(`fp_count_nonzero:${report.fpCount}`)
  if (report.cleanTwinFpCount > G4.cleanTwinFpCount) reasons.push(`clean_twin_fp_nonzero:${report.cleanTwinFpCount}`)
  if (report.unmeasuredCleanTwinRuns > G4.unmeasuredCleanTwinRuns) reasons.push(`clean_twin_unmeasured:${report.unmeasuredCleanTwinRuns}`)
  if (report.overall.cleanTwins === 0) reasons.push('clean_twin_missing')
  if (report.minSplitNonTsShare < G4.minNonTsShare) reasons.push(`polyglot_share_low:${report.minSplitNonTsShare}<${G4.minNonTsShare}`)
  if (report.polyglotDeltaPp !== null && report.polyglotDeltaPp > G4.maxPolyglotDeltaPp) reasons.push(`polyglot_delta:${report.polyglotDeltaPp}pp>${G4.maxPolyglotDeltaPp}pp`)
  for (const s of G4.requireSplits) if (!report.splits.includes(s)) reasons.push(`split_unmeasured:${s}`)
  if (G4.requireSplits.length >= 2 && report.generalizationGapPp === null) reasons.push('generalization_gap_unmeasured')
  if (report.generalizationGapPp !== null && report.generalizationGapPp > G4.maxGeneralizationGapPp) {
    reasons.push(`generalization_gap:${report.generalizationGapPp}pp>${G4.maxGeneralizationGapPp}pp`)
  }
  if (G4.requireDualMode && !(report.modes.includes('no_llm') && report.modes.includes('agentic'))) reasons.push('dual_mode_required')
  rules.push({ rule: 'G4', status: reasons.length ? 'fail' : 'pass', reasons })

  return { gate: spec.id, verdict: rules.some((r) => r.status === 'fail') ? 'FAIL' : 'PASS', rules, alarms }
}

// ---------------------------------------------------------------------------------------------------------------
// Ledger rows
// ---------------------------------------------------------------------------------------------------------------

export interface KovoBenchLedgerRow {
  schema: 'kovo-bench-ledger/v1'
  timestamp: string
  gitSha: string
  tier: BenchTier
  suite: BenchSuite
  split: BenchSplit
  mode: BenchMode
  recall: number | null
  fpCount: number
  cleanTwinFpCount: number
  nonTsShare: number
  costUsd: number
  durationSec: number
  /** Synthetic-vs-real calibration ratio (Tier 3 held-out rows only, when a Tier 2 held-out row exists). */
  srcr: number | null
  /** Optional: marks a per-vuln-family recall row (G3 sign agreement). Aggregate rows omit it. */
  vulnFamily?: string
  /** Optional: G5 saturation pack label (defaults to `suite`). */
  pack?: string
}

export const LEDGER_ROW_KEYS = [
  'schema', 'timestamp', 'gitSha', 'tier', 'suite', 'split', 'mode', 'recall', 'fpCount', 'cleanTwinFpCount',
  'nonTsShare', 'costUsd', 'durationSec', 'srcr',
] as const

/** Optional extension keys shared with `scripts/lib/bench-calibration.ts` (one ledger format for summary + calibrate). */
export const LEDGER_ROW_OPTIONAL_KEYS = ['vulnFamily', 'pack'] as const
/** Lowercase label for `vulnFamily` / `pack` (no paths, URLs, or free text). */
export const LEDGER_LABEL_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/

export function validateLedgerRow(raw: unknown): string[] {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return ['row must be an object']
  const r = raw as Record<string, unknown>
  const issues: string[] = []
  for (const k of LEDGER_ROW_KEYS) if (!Object.hasOwn(r, k)) issues.push(`missing ${k}`)
  const known: readonly string[] = [...LEDGER_ROW_KEYS, ...LEDGER_ROW_OPTIONAL_KEYS]
  for (const k of Object.keys(r)) if (!known.includes(k)) issues.push(`unknown key ${k}`)
  if (r.schema !== 'kovo-bench-ledger/v1') issues.push('schema must be kovo-bench-ledger/v1')
  if (typeof r.timestamp !== 'string' || Number.isNaN(Date.parse(r.timestamp))) issues.push('timestamp must be ISO-8601')
  if (typeof r.gitSha !== 'string' || !/^[0-9a-f]{7,40}$/.test(r.gitSha)) issues.push('gitSha must be hex')
  if (r.tier !== 1 && r.tier !== 2 && r.tier !== 3) issues.push('bad tier')
  if (!GRADER_SUITES.includes(r.suite as BenchSuite)) issues.push('bad suite')
  if (normalizeSplit(r.split) !== r.split) issues.push('bad split')
  if (normalizeMode(r.mode) !== r.mode) issues.push('bad mode')
  if (r.recall !== null && !(isNum(r.recall) && r.recall >= 0 && r.recall <= 1)) issues.push('recall must be 0..1 or null')
  for (const k of ['fpCount', 'cleanTwinFpCount'] as const) if (!(Number.isInteger(r[k]) && (r[k] as number) >= 0)) issues.push(`${k} must be a non-negative integer`)
  for (const k of ['nonTsShare', 'costUsd', 'durationSec'] as const) if (!(isNum(r[k]) && (r[k] as number) >= 0)) issues.push(`${k} must be >= 0`)
  if (r.srcr !== null && !(isNum(r.srcr) && r.srcr >= 0)) issues.push('srcr must be >= 0 or null')
  for (const k of LEDGER_ROW_OPTIONAL_KEYS) {
    if (Object.hasOwn(r, k) && !(typeof r[k] === 'string' && LEDGER_LABEL_RE.test(r[k] as string))) issues.push(`${k} must be a lowercase label`)
  }
  return issues
}

/** Latest Tier 2 held-out aggregate recall for a mode (the SRCR denominator); per-family rows are skipped. */
export function latestTier2HeldoutRecall(rows: readonly KovoBenchLedgerRow[], mode: BenchMode): number | null {
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i]
    if (r.vulnFamily === undefined && r.tier === 2 && r.split === 'frozen_heldout' && r.mode === mode && r.recall !== null) return r.recall
  }
  return null
}

/** One ledger row per graded (split, mode) cell. Cost/duration are attributed to the report as a whole. */
export function ledgerRowsFromReport(report: BenchReport, meta: { timestamp: string; gitSha: string }, prior: readonly KovoBenchLedgerRow[] = []): KovoBenchLedgerRow[] {
  const cellCount = Math.max(1, report.cells.length)
  return report.cells.map((cell) => {
    const t2 = report.tier === 3 && cell.split === 'frozen_heldout' ? latestTier2HeldoutRecall(prior, cell.mode) : null
    return {
      schema: 'kovo-bench-ledger/v1',
      timestamp: meta.timestamp,
      gitSha: meta.gitSha,
      tier: report.tier,
      suite: report.suite,
      split: cell.split,
      mode: cell.mode,
      recall: cell.recall,
      fpCount: cell.fpCount,
      cleanTwinFpCount: cell.cleanTwinFpCount,
      nonTsShare: cell.nonTsShare,
      costUsd: round2(report.costUsd / cellCount),
      durationSec: round1(report.durationSec / cellCount),
      srcr: t2 !== null && cell.recall !== null ? computeSrcr(cell.recall, t2) : null,
    }
  })
}

/** Repo-relative display path (never absolute host paths in structured output). */
export function repoRel(p: string, repoRoot: string = REPO_ROOT): string {
  const rel = relative(repoRoot, resolve(p))
  return rel.startsWith('..') ? '<outside-repo>' : rel
}
