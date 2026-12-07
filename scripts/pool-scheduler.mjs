#!/usr/bin/env node
/**
 * pool-scheduler: load-aware compute placement across the pool {local, kovo-worker-1, ...}.
 *
 * Replaces arbitrary static concurrency caps. It places each job on the node with the most
 * live + predicted headroom, and it applies admission backpressure when every node is saturated.
 *
 * Pool registry (first match wins):
 *   1. `KOVO_COMPUTE_POOL`: JSON (`[...]` / `{"nodes": [...]}`) or a comma list (`local,kovo-worker-1`).
 *   2. `${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json`: same JSON shape.
 *   3. `DEFAULT_POOL` (`local` + `kovo-worker-1`).
 * Node entry: "<name>" or { name, host?, interactive?, reserveCoresRatio?, reserveRamGb?, disabled? }.
 * The node named `local` is this host. Every other node is an SSH alias (`host` defaults to `name`),
 * probed with BatchMode SSH only. No credentials, no interactive prompts, no remote writes.
 *
 * Telemetry (`probePool`):
 *  - local: os.loadavg(), os.cpus().length, /proc/meminfo (MemTotal, MemAvailable), and counts of
 *    active heavy processes (tsc, node --test, docker, chromium, claude).
 *  - remote: ONE `ssh -o ConnectTimeout=3 -o BatchMode=yes -- <host> <probe>` call. It prints
 *    `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavyProcs [diskKb containers rssKb]]`.
 *  - both: `diskAvailGb`, `activeContainers`, `containerRssGb` (scripts/lib/pool-disk-quota.mjs).
 *    A timeout or error marks the node `offline` and never throws.
 *
 * Placement (`selectNode`):
 *  - reserve: interactive nodes (`local`) keep 40% of cores + 16 GiB RAM for the desktop, IDE,
 *    browser, and other rooms. Headless nodes keep 15% of cores + 6 GiB (up to 85% utilization).
 *  - effectiveFreeRatio = min(freeCpuRatio, freeRamRatio) after subtracting BOTH the live load1 /
 *    used RAM AND the predicted cost of jobs already in flight on that node. Probed heavy processes
 *    the caller does not track as in-flight jobs (other rooms / batches) each reserve
 *    HEAVY_PROC_BURST_CORES; CPU uses max(load1, that burst reserve), so idle-but-active workers
 *    (e.g. 20 `claude` sessions waiting on the API at load ~0) still count against the node.
 *  - filter: online + capabilities (requiresClaude / requiresDocker / requiresKvm; Docker kinds also need
 *    >= 25 GiB free disk and room under the container ceiling: `disk_low` / `containers_saturated`) + the job fits in
 *    the free cores/RAM (clamped to node capacity, so an oversized job still runs on an idle node).
 *  - headless-first: while any eligible headless node keeps >= HEADLESS_FIRST_MIN_RATIO (30%) headroom,
 *    interactive nodes (`local`) are only picked after every such headless node.
 *  - pick the highest effectiveFreeRatio; near-ties (within NEAR_TIE_RATIO) -> fewest active slots, then
 *    least-recently-placed (`lastPlacedAt`, so workers alternate), then fewest in-flight cores, then pool
 *    order. If every capable node is below MIN_HEADROOM (15%), return
 *    { action: 'wait', reason: 'pool_saturated', bestHeadroom }. That is admission backpressure.
 *
 * Cross-process leases (`scripts/lib/pool-leases.mjs`): `pick` folds every live lease into the
 *    in-flight load and records its own placement lease (`leaseId`) in one locked transaction, so
 *    concurrent picks from separate processes never stampede the same node.
 *
 * CLI:
 *   node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
 *   node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>] [--no-lease] [--dry-run]
 *        [--lease-pid <pid>] [--lease-ttl-ms <ms>]
 *   node scripts/pool-scheduler.mjs release --lease-id <id>
 *     (exit 0 = placed, 3 = wait / no eligible node, 2 = usage error)
 *
 * Zero dependencies.
 */

import { execFile, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { accessSync, constants as fsConstants, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { cpus, freemem, homedir, loadavg, totalmem } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  leasesDisabled,
  leasesToInflight,
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from './lib/pool-leases.mjs'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { resolveRemoteRepoDir } from './lib/pool-remote-repo-dir.mjs'
import { DEFAULT_JOB_KIND, DEFAULT_POOL, JOB_PROFILES, RESERVES, leaseTtlMs } from './lib/pool-profiles.mjs'
import { REMOTE_DISK_PROBE_FIELDS, REMOTE_DISK_PROBE_SH, dockerAdmission, parseRemoteDiskFields } from './lib/pool-disk-quota.mjs'
import { probeLocalDiskAndContainers, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { gcPool } from './lib/docker-node-gc.mjs'
export { DEFAULT_JOB_KIND, DEFAULT_LEASE_TTL_MS, DEFAULT_POOL, JOB_PROFILES, LEASE_TTL_MS, RESERVES, leaseTtlMs } from './lib/pool-profiles.mjs'

export const USAGE_EXIT_CODE = 2
export const WAIT_EXIT_CODE = 3
export const REMOTE_UNREACHABLE_EXIT_CODE = 75
export const MIN_HEADROOM = 0.15
export const DEFAULT_SSH_TIMEOUT_MS = 3000
export const REMOTE_PATH_PREFIX = '$HOME/.local/bin:$HOME/.local/share/mise/shims'
export const DEFAULT_REMOTE_REPO_DIR = '~/guardian-lab/repo'
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
const REMOTE_OUT_SHA_MARKER = '__KOVO_REMOTE_OUT_SHA__='
/** Build stamp (one line, full commit sha the shared build/ was produced from); written by merge-stream / sync-remote-main. */
export const BUILD_SHA_STAMP = 'build/.kovo-build-sha'
/** SSH keepalives for long remote jobs: a dead link fails within ~90s instead of hanging until the job timeout. */
export const SSH_KEEPALIVE_OPTS = Object.freeze(['-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3'])
const REMOTE_PREFLIGHT_MARKER = '__KOVO_PREFLIGHT__='
/** Remote probe hard kill = ssh timeout + this grace (ConnectTimeout only bounds the TCP connect). */
export const SSH_KILL_GRACE_MS = 2000
/** A job's predicted cost counts in full until load1 / MemAvailable catch up with it ... */
export const INFLIGHT_RAMP_MS = 60_000
/** ... then fades to this share, which stays reserved for its bursts (no double counting). */
export const INFLIGHT_RESIDUAL = 0.5
const KB_PER_GB = 1024 * 1024

/** Burst cores reserved per probed heavy process not tracked in flight (a settled coding worker's residual). */
export const HEAVY_PROC_BURST_CORES = JOB_PROFILES['coding-worker'].cores * INFLIGHT_RESIDUAL

export class PoolConfigError extends Error {}

const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const GIT_SHA_RE = /^[0-9a-f]{7,40}$/i
const GIT_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const REMOTE_DIR_RE = /^(?:~\/|\/)[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/

export function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

export function validateRemoteRepoDir(dir) {
  if (typeof dir !== 'string' || !REMOTE_DIR_RE.test(dir) || dir.split('/').includes('..')) {
    throw new PoolConfigError(`invalid remote repo dir ${JSON.stringify(dir)} (must start with ~/ or / with safe path characters)`)
  }
  return dir
}

export function remotePathExpr(dir) {
  const valid = validateRemoteRepoDir(dir)
  return valid.startsWith('~/') ? `"$HOME"/${shellQuote(valid.slice(2))}` : shellQuote(valid)
}

export function validateBranchName(branch) {
  if (
    typeof branch !== 'string' ||
    !GIT_BRANCH_RE.test(branch) ||
    branch.includes('..') ||
    branch.includes('//') ||
    branch.endsWith('/') ||
    branch.endsWith('.lock') ||
    branch.startsWith('-')
  ) {
    throw new PoolConfigError(`invalid git branch name ${JSON.stringify(branch)}`)
  }
  return branch
}

export function validateSha(sha, label = 'sha') {
  if (typeof sha !== 'string' || !GIT_SHA_RE.test(sha)) {
    throw new PoolConfigError(`invalid ${label} ${JSON.stringify(sha)}`)
  }
  return sha
}

function normalizeNode(entry, i) {
  const raw = typeof entry === 'string' ? { name: entry.trim() } : entry
  if (!raw || typeof raw !== 'object' || typeof raw.name !== 'string' || !NODE_NAME_RE.test(raw.name)) {
    throw new PoolConfigError(`compute pool node #${i} has an invalid name ${JSON.stringify(raw?.name ?? entry)}`)
  }
  const local = raw.name === 'local'
  const host = local ? undefined : raw.host ?? raw.name
  if (!local && (typeof host !== 'string' || !NODE_NAME_RE.test(host))) {
    throw new PoolConfigError(`compute pool node "${raw.name}" has an invalid ssh host alias ${JSON.stringify(host)}`)
  }
  const ratio = raw.reserveCoresRatio
  if (ratio !== undefined && !(typeof ratio === 'number' && ratio >= 0 && ratio < 1)) {
    throw new PoolConfigError(`compute pool node "${raw.name}": reserveCoresRatio must be in [0, 1)`)
  }
  const ram = raw.reserveRamGb
  if (ram !== undefined && !(typeof ram === 'number' && ram >= 0)) {
    throw new PoolConfigError(`compute pool node "${raw.name}": reserveRamGb must be >= 0`)
  }
  const repoDir = !local && raw.repoDir !== undefined ? validateRemoteRepoDir(raw.repoDir) : undefined
  return {
    name: raw.name,
    local,
    ...(host ? { host } : {}),
    interactive: typeof raw.interactive === 'boolean' ? raw.interactive : local,
    ...(ratio !== undefined ? { reserveCoresRatio: ratio } : {}),
    ...(ram !== undefined ? { reserveRamGb: ram } : {}),
    ...(repoDir ? { repoDir } : {}),
  }
}

function parsePoolSpec(text, source) {
  const t = text.trim()
  let list
  if (t.startsWith('[') || t.startsWith('{')) {
    let parsed
    try {
      parsed = JSON.parse(t)
    } catch (err) {
      throw new PoolConfigError(`${source}: invalid JSON (${err?.message ?? err})`)
    }
    list = Array.isArray(parsed) ? parsed : parsed?.nodes
    if (!Array.isArray(list)) throw new PoolConfigError(`${source}: expected a JSON array or {"nodes": [...]}`)
  } else {
    list = t.split(/[\s,]+/).filter(Boolean)
  }
  const nodes = list.filter((e) => !(e && typeof e === 'object' && e.disabled === true)).map(normalizeNode)
  if (nodes.length === 0) throw new PoolConfigError(`${source}: the compute pool is empty`)
  const names = new Set()
  for (const n of nodes) {
    if (names.has(n.name)) throw new PoolConfigError(`${source}: duplicate node "${n.name}"`)
    names.add(n.name)
  }
  return nodes
}

export function poolConfigPath(env = process.env) {
  return join(env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'), 'compute-pool.json')
}

/** Resolve the pool registry: KOVO_COMPUTE_POOL, then compute-pool.json, then DEFAULT_POOL. */
export function loadPoolConfig({ env = process.env, readFile = (p) => readFileSync(p, 'utf8'), exists = existsSync } = {}) {
  if (env.KOVO_COMPUTE_POOL?.trim()) return parsePoolSpec(env.KOVO_COMPUTE_POOL, 'KOVO_COMPUTE_POOL')
  const path = poolConfigPath(env)
  if (exists(path)) return parsePoolSpec(readFile(path), path)
  return DEFAULT_POOL.map((n) => ({ ...n }))
}

// ---------------------------------------------------------------------------------------------
// Telemetry probes
// ---------------------------------------------------------------------------------------------

const HEAVY_PATTERNS = Object.freeze({
  tsc: /(?:^|[/\s])tsc(?:\.js)?(?:\s|$)/,
  nodeTest: /(?:^|\/)node\S*\s(?:.*\s)?--test(?:\s|=|$)/,
  docker: /(?:^|\/)(?:docker|docker-compose|buildkitd)(?:\s|$)/,
  chromium: /(?:^|\/)(?:chromium|chrome|headless_shell)(?:\s|$)/,
  claude: /(?:^|\/)claude(?:\s|$)/,
  tooling: /(?:^|[/\s])(?:tsx|oxfmt|esbuild)(?:\.(?:sh|mjs|cjs|js|ts))?(?:\s|$)/,
  gate: /(?:^|[/\s])(?:worker-gate|run-fast-tests|run-static-checks)(?:\.(?:sh|mjs|cjs|js|ts))?(?:\s|$)/,
})

/** Count active heavy processes from `ps -eo args=` output (chromium helpers with --type= skipped). */
export function countHeavyProcesses(psText) {
  const counts = { tsc: 0, nodeTest: 0, docker: 0, chromium: 0, claude: 0, tooling: 0, gate: 0, total: 0 }
  for (const line of String(psText).split('\n')) {
    const args = line.trim()
    if (!args) continue
    for (const [kind, re] of Object.entries(HEAVY_PATTERNS)) {
      if (kind === 'chromium' && args.includes('--type=')) continue
      if (re.test(args)) {
        counts[kind]++
        counts.total++
        break
      }
    }
  }
  return counts
}

export function parseMeminfo(text) {
  const kb = (key) => {
    const m = new RegExp(`^${key}:\\s+(\\d+)\\s*kB`, 'm').exec(text)
    return m ? Number(m[1]) : undefined
  }
  return { memTotalKb: kb('MemTotal'), memAvailKb: kb('MemAvailable') }
}

function onPath(bin, env) {
  for (const dir of String(env.PATH ?? '').split(delimiter)) {
    if (!dir) continue
    try {
      accessSync(join(dir, bin), fsConstants.X_OK)
      return true
    } catch {
      // not in this PATH entry; keep looking
    }
  }
  return false
}

function defaultPs() {
  return new Promise((r) => {
    execFile('ps', ['-eo', 'args='], { encoding: 'utf8', timeout: 2000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout) => r(err ? null : stdout))
  })
}

/** Probe this host. deps: { env, readFile, loadavg, cpuCount, ps, exists, totalmem, freemem, disk }. */
export async function probeLocal(node = DEFAULT_POOL[0], deps = {}) {
  const env = deps.env ?? process.env
  const readFile = deps.readFile ?? ((p) => readFileSync(p, 'utf8'))
  const exists = deps.exists ?? existsSync
  const [load1, load5] = (deps.loadavg ?? loadavg)()
  let mem = {}
  try {
    mem = parseMeminfo(readFile('/proc/meminfo'))
  } catch (err) {
    mem = { probeNote: `meminfo unavailable (${err?.code ?? 'error'}); os.freemem fallback` }
  }
  const memTotalKb = mem.memTotalKb ?? Math.round((deps.totalmem ?? totalmem)() / 1024)
  const memAvailKb = mem.memAvailKb ?? Math.round((deps.freemem ?? freemem)() / 1024)
  const psText = await (deps.ps ?? defaultPs)()
  return {
    ...node,
    online: true,
    load1,
    load5,
    nproc: deps.cpuCount ?? cpus().length,
    memTotalKb,
    memAvailKb,
    hasClaude: onPath('claude', env),
    hasDocker: onPath('docker', env),
    hasKvm: exists('/dev/kvm'),
    heavyProcs: psText == null ? null : countHeavyProcesses(psText),
    ...(deps.disk ?? probeLocalDiskAndContainers)({ env }),
    ...(mem.probeNote ? { probeNote: mem.probeNote } : {}),
  }
}

/**
 * Remote probe script (POSIX sh, read-only). The KOVO_POOL_PROBE marker keeps the probe's own
 * command line out of the heavy-process count.
 */
/**
 * awk program counting heavy processes in remote `ps -eo args=` output (parity with
 * countHeavyProcesses): skips the probe itself and chromium helpers (`--type=renderer|gpu-process|...`),
 * so one headless browser counts once instead of once per helper. Exported for hermetic tests.
 */
export const REMOTE_HEAVY_PROC_AWK =
  '/KOVO_POOL_PROBE/{next} ' +
  '/(^|\\/)(chromium|chrome|headless_shell)( |$)/ && /--type=/{next} ' +
  '/(^|\\/)(tsc|docker|docker-compose|buildkitd|chromium|chrome|headless_shell|claude)( |$)|--test( |$)|' +
  '(^|[\\/ ])(tsx|oxfmt|esbuild|worker-gate|run-fast-tests|run-static-checks)(\\.(sh|mjs|cjs|js|ts))?( |$)/{n++} ' +
  'END{print n+0}'

export const REMOTE_PROBE_SCRIPT = [
  'KOVO_POOL_PROBE=1',
  `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
  'read l1 l5 _r < /proc/loadavg',
  'n=$(nproc)',
  "t=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)",
  "a=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)",
  'c=0; { command -v claude || [ -x "$HOME/.local/bin/claude" ]; } >/dev/null 2>&1 && c=1',
  'd=0; command -v docker >/dev/null 2>&1 && d=1',
  'k=0; [ -e /dev/kvm ] && k=1',
  `h=$(ps -eo args= 2>/dev/null | awk '${REMOTE_HEAVY_PROC_AWK}')`,
  ...REMOTE_DISK_PROBE_SH,
  `echo "$l1 $l5 $n $t $a $c $d $k $h ${REMOTE_DISK_PROBE_FIELDS}"`,
].join('; ')

/** Parse `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavyProcs [diskKb containers rssKb]]`. */
export function parseRemoteProbe(stdout) {
  const line = String(stdout).trim().split('\n').at(-1) ?? ''
  const f = line.trim().split(/\s+/)
  const nums = f.map(Number)
  if (f.length < 7 || nums.slice(0, 7).some((v) => !Number.isFinite(v)) || nums[2] < 1 || nums[3] <= 0) return null
  return {
    load1: nums[0],
    load5: nums[1],
    nproc: nums[2],
    memTotalKb: nums[3],
    memAvailKb: nums[4],
    hasClaude: nums[5] === 1,
    hasDocker: nums[6] === 1,
    hasKvm: f.length > 7 ? nums[7] === 1 : false,
    heavyProcs: f.length > 8 && Number.isFinite(nums[8]) ? { total: nums[8] } : null,
    ...(f.length > 9 ? parseRemoteDiskFields(nums.slice(9, 12)) : {}),
  }
}

/** Run ssh with a hard timeout. Resolves { code, stdout, error } and never rejects. */
export function sshExec(host, script, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, sshBin = process.env.KOVO_SSH_BIN || 'ssh' } = {}) {
  return new Promise((r) => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child
    try {
      child = spawn(sshBin, ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, script], { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      r({ code: null, stdout: '', error: err?.code ?? 'spawn_failed' })
      return
    }
    let stdout = ''
    let settled = false
    const done = (res) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      r(res)
    }
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      done({ code: null, stdout, error: 'timeout' })
    }, sshTimeoutMs + SSH_KILL_GRACE_MS)
    timer.unref?.()
    child.stdout.on('data', (c) => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', (err) => done({ code: null, stdout, error: err?.code ?? 'spawn_failed' }))
    child.on('close', (code) => done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` }))
  })
}

/** Probe one SSH node. A failure marks it offline (`offlineReason`) and never throws. */
export async function probeRemote(node, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, exec = sshExec } = {}) {
  const started = Date.now()
  const res = await exec(node.host ?? node.name, REMOTE_PROBE_SCRIPT, { sshTimeoutMs })
  const parsed = res.code === 0 ? parseRemoteProbe(res.stdout) : null
  if (!parsed) return { ...node, online: false, offlineReason: res.error ?? (res.code === 0 ? 'unparseable_probe' : 'ssh_failed'), probeMs: Date.now() - started }
  return { ...node, online: true, ...parsed, probeMs: Date.now() - started }
}

/**
 * Probe every node in parallel. Resolves { probedAt, nodes: [state...] } in pool order.
 * deps: { local: probeLocal deps, exec: ssh executor (tests) }.
 */
export async function probePool({ nodes = loadPoolConfig(), sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, deps = {} } = {}) {
  const states = await Promise.all(
    nodes.map((n) => (n.local ? probeLocal(n, deps.local) : probeRemote(n, { sshTimeoutMs, exec: deps.exec }))),
  )
  return { probedAt: Date.now(), nodes: states }
}

// ---------------------------------------------------------------------------------------------
// Placement
// ---------------------------------------------------------------------------------------------

export function resolveProfile(jobKind) {
  if (jobKind && typeof jobKind === 'object') return jobKind
  const p = JOB_PROFILES[jobKind]
  if (!p) throw new PoolConfigError(`unknown job kind "${jobKind}" (known: ${Object.keys(JOB_PROFILES).join(', ')})`)
  return p
}

function reserveFor(node) {
  const base = node.interactive ? RESERVES.interactive : RESERVES.headless
  return { coresRatio: node.reserveCoresRatio ?? base.coresRatio, ramGb: node.reserveRamGb ?? base.ramGb }
}

const clamp01 = (v) => (Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0)
const round = (v, d = 3) => Math.round(v * 10 ** d) / 10 ** d

/**
 * Headroom of one node after its reserve, live load, predicted in-flight cost ({ cores, ramGb, jobs }),
 * and the burst reserve of probed heavy processes beyond the `jobs` already tracked in flight.
 */
export function computeHeadroom(node, inflight = {}) {
  const reserve = reserveFor(node)
  const inflightCores = inflight.cores ?? 0
  const inflightRamGb = inflight.ramGb ?? 0
  const heavyProcs = Number.isFinite(node.heavyProcs?.total) ? node.heavyProcs.total : 0
  const untrackedHeavy = Math.max(0, heavyProcs - (inflight.jobs ?? 0))
  const heavyBurstCores = untrackedHeavy * HEAVY_PROC_BURST_CORES
  const usableCores = node.nproc * (1 - reserve.coresRatio)
  const freeCores = usableCores - Math.max(node.load1 ?? 0, heavyBurstCores) - inflightCores
  const usableRamGb = node.memTotalKb / KB_PER_GB - reserve.ramGb
  const freeRamGb = node.memAvailKb / KB_PER_GB - reserve.ramGb - inflightRamGb
  const freeCpuRatio = usableCores > 0 ? clamp01(freeCores / usableCores) : 0
  const freeRamRatio = usableRamGb > 0 ? clamp01(freeRamGb / usableRamGb) : 0
  return {
    reserveCoresRatio: reserve.coresRatio,
    reserveRamGb: reserve.ramGb,
    usableCores: round(usableCores, 2),
    freeCores: round(freeCores, 2),
    usableRamGb: round(usableRamGb, 2),
    freeRamGb: round(freeRamGb, 2),
    inflightCores: round(inflightCores, 2),
    inflightRamGb: round(inflightRamGb, 2),
    heavyProcs,
    heavyBurstCores: round(heavyBurstCores, 2),
    activeSlots: untrackedHeavy + (inflight.jobs ?? 0),
    freeCpuRatio: round(freeCpuRatio),
    freeRamRatio: round(freeRamRatio),
    effectiveFreeRatio: round(Math.min(freeCpuRatio, freeRamRatio)),
  }
}

function capable(node, prof) {
  if (!node.online) return 'offline'
  if (prof.requiresClaude && !node.hasClaude) return 'requires_claude'
  if (prof.requiresDocker && !node.hasDocker) return 'requires_docker'
  if (prof.requiresDocker && dockerAdmission(node)) return dockerAdmission(node) // disk_low | containers_saturated
  if (prof.requiresKvm && !node.hasKvm) return 'requires_kvm'
  return null
}

/** Headless nodes at or above this headroom are preferred over interactive nodes (desktop protection). */
export const HEADLESS_FIRST_MIN_RATIO = 0.3
/** Candidates whose effectiveFreeRatio is within this of the best are tie-broken (slots, then LRP). */
export const NEAR_TIE_RATIO = 0.05

/**
 * Pick the node for one job. `poolState` is probePool()'s result (or its `nodes` array);
 * `inflightByNode` maps node name -> { cores, ramGb, jobs } already scheduled there (see inflightLoad /
 * leasesToInflight). `lastPlacedAt` maps node name -> epoch ms of its last placement (LRP tie-break).
 * Returns { action: 'place', node, ... } or { action: 'wait', reason, bestHeadroom, bestNode, ... }.
 */
export function selectNode(
  poolState,
  jobKind = DEFAULT_JOB_KIND,
  inflightByNode = {},
  { minHeadroom = MIN_HEADROOM, lastPlacedAt = {} } = {},
) {
  const prof = resolveProfile(jobKind)
  const nodes = Array.isArray(poolState) ? poolState : poolState?.nodes ?? []
  const rejected = []
  const rows = []
  nodes.forEach((node, order) => {
    const why = capable(node, prof)
    if (why) {
      rejected.push({ node: node.name, reason: why })
      return
    }
    const h = computeHeadroom(node, inflightByNode?.[node.name])
    const fits = h.freeCores >= Math.min(prof.cores, h.usableCores) && h.freeRamGb >= Math.min(prof.ramGb, h.usableRamGb)
    const placedAt = Number(lastPlacedAt?.[node.name]) || 0
    rows.push({ node, order, h, placedAt, eligible: fits && h.effectiveFreeRatio >= minHeadroom })
  })
  if (rows.length === 0) return { action: 'wait', reason: 'no_eligible_node', bestHeadroom: null, bestNode: null, rejected }
  const tieBreak = (a, b) =>
    a.h.activeSlots - b.h.activeSlots || a.placedAt - b.placedAt || a.h.inflightCores - b.h.inflightCores || a.order - b.order
  rows.sort((a, b) => b.h.effectiveFreeRatio - a.h.effectiveFreeRatio || tieBreak(a, b))
  let pool = rows.filter((r) => r.eligible)
  if (pool.length === 0) {
    return { action: 'wait', reason: 'pool_saturated', bestHeadroom: rows[0].h.effectiveFreeRatio, bestNode: rows[0].node.name, rejected }
  }
  const headlessFirst = pool.filter((r) => !r.node.interactive && r.h.effectiveFreeRatio >= HEADLESS_FIRST_MIN_RATIO)
  if (headlessFirst.length > 0) pool = headlessFirst
  const top = pool[0].h.effectiveFreeRatio
  const best = pool.filter((r) => top - r.h.effectiveFreeRatio <= NEAR_TIE_RATIO + 1e-9).sort(tieBreak)[0]
  return {
    action: 'place',
    node: best.node.name,
    local: !!best.node.local,
    ...(best.node.host ? { host: best.node.host } : {}),
    effectiveFreeRatio: best.h.effectiveFreeRatio,
    headroom: best.h,
    rejected,
  }
}

/** Weight of an in-flight job's predicted cost at `ageMs` (full, then fading to INFLIGHT_RESIDUAL). */
export function inflightWeight(ageMs, { rampMs = INFLIGHT_RAMP_MS, residual = INFLIGHT_RESIDUAL } = {}) {
  if (!(ageMs > 0)) return 1
  return Math.max(residual, 1 - (ageMs / rampMs) * (1 - residual))
}

/** Sum predicted in-flight cost per node from [{ node, kind, startedAt }]. */
export function inflightLoad(entries, { now = Date.now(), rampMs, residual } = {}) {
  const out = {}
  for (const e of entries) {
    if (!e?.node) continue
    const p = resolveProfile(e.kind ?? DEFAULT_JOB_KIND)
    const w = e.startedAt ? inflightWeight(now - e.startedAt, { rampMs, residual }) : 1
    const acc = (out[e.node] ??= { cores: 0, ramGb: 0, jobs: 0 })
    acc.cores += p.cores * w
    acc.ramGb += p.ramGb * w
    acc.jobs++
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Remote git-bundle execution (runRemoteGate + runRemoteJob)
// ---------------------------------------------------------------------------------------------

function execFilePromise(cmd, args, { cwd, env, timeoutMs } = {}) {
  return new Promise((r) => {
    execFile(cmd, args, { cwd, env, encoding: 'utf8', timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (!err) {
        r({ code: 0, stdout: stdout ?? '', stderr: stderr ?? '' })
        return
      }
      const code = typeof err.code === 'number' ? err.code : null
      r({ code, stdout: stdout ?? '', stderr: stderr ?? '', error: err.killed ? 'timeout' : String(err.code ?? err.message) })
    })
  })
}

function spawnStreamingPromise(cmd, args, { cwd, env, stdout, stderr, onStderrLine } = {}) {
  return new Promise((r) => {
    let child
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      r({ code: null, error: err?.code ?? 'spawn_failed' })
      return
    }
    let errBuf = ''
    child.stdout?.on('data', (chunk) => stdout?.write?.(chunk))
    child.stderr?.on('data', (chunk) => {
      if (!onStderrLine) {
        stderr?.write?.(chunk)
        return
      }
      errBuf += chunk.toString('utf8')
      let nl
      while ((nl = errBuf.indexOf('\n')) !== -1) {
        const line = errBuf.slice(0, nl)
        errBuf = errBuf.slice(nl + 1)
        if (!onStderrLine(line)) stderr?.write?.(`${line}\n`)
      }
    })
    child.on('error', (err) => r({ code: null, error: err?.code ?? 'spawn_failed' }))
    child.on('close', (code, sig) => {
      if (onStderrLine && errBuf) {
        if (!onStderrLine(errBuf)) stderr?.write?.(errBuf)
      }
      const exitCode = typeof code === 'number' ? code : 128 + (sig === 'SIGKILL' ? 9 : sig === 'SIGINT' ? 2 : 15)
      r({ code: exitCode, error: exitCode === 0 ? undefined : `exit_${exitCode}` })
    })
  })
}

/** Build the remote preflight POSIX sh script (checks repo + existing commits + allocates 0700 temp dir). */
export function buildRemotePreflightScript({ remoteRepoDir = DEFAULT_REMOTE_REPO_DIR, sha, baseSha } = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : null
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `R=${repoExpr}`,
    `if [ ! -d "$R/.git" ] && [ ! -f "$R/.git" ]; then echo ${shellQuote(`${REMOTE_PREFLIGHT_MARKER}NO_REPO`)}; exit 0; fi`,
    `hs=0; git -C "$R" cat-file -e ${shellQuote(`${validSha}^{commit}`)} 2>/dev/null && hs=1`,
    validBase
      ? `hb=0; git -C "$R" cat-file -e ${shellQuote(`${validBase}^{commit}`)} 2>/dev/null && hb=1`
      : 'hb=0',
    'rh=$(git -C "$R" rev-parse --verify HEAD 2>/dev/null || echo none)',
    'kt="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"; mkdir -p "$kt"',
    'td=$(mktemp -d "$kt/kovo-remote-XXXXXX") && chmod 700 "$td"',
    `echo "${REMOTE_PREFLIGHT_MARKER}OK $hs $hb $rh $td"`,
  ].join('; ')
}

const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/

/** Parse stdout from buildRemotePreflightScript(). */
export function parseRemotePreflight(stdout) {
  const lines = String(stdout ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  const line = [...lines].reverse().find((l) => l.startsWith(REMOTE_PREFLIGHT_MARKER))
  if (!line) return null
  const payload = line.slice(REMOTE_PREFLIGHT_MARKER.length).trim()
  if (payload === 'NO_REPO') return { ok: false, noRepo: true }
  const parts = payload.split(/\s+/)
  if (parts[0] !== 'OK' || parts.length < 5) return null
  const hasSha = parts[1] === '1'
  const hasBase = parts[2] === '1'
  const remoteHead = GIT_SHA_RE.test(parts[3]) ? parts[3] : null
  const remoteTmp = parts[4]
  if (!REMOTE_TMP_RE.test(remoteTmp) || remoteTmp.split('/').includes('..')) return null
  return { ok: true, noRepo: false, hasSha, hasBase, remoteHead, remoteTmp }
}

/** Build the POSIX sh script that unpacks a bundle (if transferred) and runs worker-gate in an isolated worktree. */
export function buildRemoteGateScript({
  remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
  remoteTmp,
  runId,
  sha,
  baseSha,
  baseRef = 'main',
  gateCmd = DEFAULT_GATE_CMD,
  forceFullGate = false,
  hasBundle = true,
  hasBaseRef = false,
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : ''
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const lines = [
    'set -eu',
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    `SHA=${shellQuote(validSha)}`,
    `BASE_SHA=${shellQuote(validBase)}`,
    'cleanup() {',
    '  rc=$?',
    '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
    '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(baseTransferRef)} >/dev/null 2>&1 || true`,
    '  rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    const refspecs = [shellQuote(`+${transferRef}:${transferRef}`)]
    if (hasBaseRef) refspecs.push(shellQuote(`+${baseTransferRef}:${baseTransferRef}`))
    lines.push(`git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${refspecs.join(' ')}`)
  }
  lines.push(
    'git -C "$REMOTE_REPO" worktree add --quiet --detach "$WT" "$SHA"',
    'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then ln -s "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
    'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ] && [ ! -L "$WT/worker/node_modules" ]; then ln -s "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
    // BH7-11: share the remote build/ only when its `.kovo-build-sha` stamp proves which commit built it
    // (the gated SHA itself, or BASE_SHA with no UI/build-config change in BASE..SHA); no stamp -> rebuild.
    `BUILD_STAMP=$(head -n1 "$REMOTE_REPO/${BUILD_SHA_STAMP}" 2>/dev/null | tr -d '[:space:]' || true)`,
    'if [ -f "$REMOTE_REPO/build/server/server.js" ] && [ -d "$REMOTE_REPO/build/client" ] && [ ! -e "$WT/build" ] && [ ! -L "$WT/build" ] && [ -n "$BUILD_STAMP" ]; then',
    '  if [ "$BUILD_STAMP" = "$SHA" ]; then',
    '    ln -s "$REMOTE_REPO/build" "$WT/build"',
    '  elif [ -n "$BASE_SHA" ] && [ "$BUILD_STAMP" = "$BASE_SHA" ] && ! git -C "$WT" diff --name-only "$BASE_SHA..$SHA" | grep -Eq \'^src/(components|routes|styles|root\\.tsx|app\\.css|entry\\.|findings-view)|^(vite|react-router|tsconfig)\\.config|^package\\.json\'; then',
    '    ln -s "$REMOTE_REPO/build" "$WT/build"',
    '  fi',
    'fi',
    'cd "$WT"',
    ...(validBase ? [`export KOVO_CONTRACT_BASE=${shellQuote(validBase)}`, `export KOVO_GATE_BASE_REF=${shellQuote(validBase)}`] : []),
    `export KOVO_MERGE_STREAM_BASE=${shellQuote(baseRef)}`,
    ...(forceFullGate ? ['export KOVO_GATE_FULL=1'] : []),
    `bash -c ${shellQuote(gateCmd)}`,
  )
  return lines.join('\n')
}

/** Build the POSIX sh script that runs a job in an isolated remote worktree and bundles any new commits on exit 0. */
export function buildRemoteJobScript({
  remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
  remoteTmp,
  runId,
  baseSha,
  branch,
  cmd,
  hasBundle = true,
  poolEnv = {},
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validBase = validateSha(baseSha, 'baseSha')
  const validBranch = branch ? validateBranchName(branch) : ''
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof cmd !== 'string' || !cmd.trim()) throw new PoolConfigError('remote job cmd must be non-empty')
  const transferRef = `refs/kovo-transfer/${runId}`
  const outRef = `refs/kovo-out/${runId}`
  const jobBranch = `kovo-job-${runId}`
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    `BASE_SHA=${shellQuote(validBase)}`,
    `TARGET_BRANCH=${shellQuote(validBranch)}`,
    'KEEP_TMP=0',
    'cleanup() {',
    '  rc=$?',
    '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
    '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
    `  git -C "$REMOTE_REPO" branch -D ${shellQuote(jobBranch)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(outRef)} >/dev/null 2>&1 || true`,
    '  rm -f "$REMOTE_TMP/in.bundle" >/dev/null 2>&1 || true',
    '  if [ "$KEEP_TMP" != "1" ]; then rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    lines.push(`git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${shellQuote(`+${transferRef}:${transferRef}`)}`)
  }
  lines.push(
    `git -C "$REMOTE_REPO" worktree add --quiet -B ${shellQuote(jobBranch)} "$WT" "$BASE_SHA"`,
    'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then ln -s "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
    'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ] && [ ! -L "$WT/worker/node_modules" ]; then ln -s "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
    ...envExports,
    ...(validBranch ? [`export KOVO_REMOTE_BRANCH=${shellQuote(validBranch)}`] : []),
    // BH7-08: run the job in its own session/process group so an ssh hangup / INT / TERM terminates the
    // whole remote tree (no orphaned workers), then exits 128+signal through the cleanup trap.
    'CMD_PID=""',
    'on_signal() {',
    '  sig_rc=$1',
    '  trap - INT TERM HUP',
    '  if [ -n "$CMD_PID" ]; then',
    '    kill -TERM -- "-$CMD_PID" 2>/dev/null || kill -TERM "$CMD_PID" 2>/dev/null || true',
    '    i=0; while [ "$i" -lt 30 ] && kill -0 -- "-$CMD_PID" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done',
    '    kill -KILL -- "-$CMD_PID" 2>/dev/null || true',
    '  fi',
    '  exit "$sig_rc"',
    '}',
    "trap 'on_signal 130' INT",
    "trap 'on_signal 143' TERM",
    "trap 'on_signal 129' HUP",
    'set +e',
    'if command -v setsid >/dev/null 2>&1; then',
    `  (cd "$WT" && exec setsid bash -c ${shellQuote(cmd)}) &`,
    'else',
    `  (cd "$WT" && exec bash -c ${shellQuote(cmd)}) &`,
    'fi',
    'CMD_PID=$!',
    'wait "$CMD_PID"',
    'cmd_rc=$?',
    'CMD_PID=""',
    'set -e',
    'if [ "$cmd_rc" -ne 0 ]; then exit "$cmd_rc"; fi',
    'OUT_SHA=""',
    'HEAD_SHA=$(git -C "$WT" rev-parse HEAD)',
    'if [ "$HEAD_SHA" != "$BASE_SHA" ]; then',
    '  OUT_SHA="$HEAD_SHA"',
    'elif [ -n "$TARGET_BRANCH" ]; then',
    '  BR_SHA=$(git -C "$REMOTE_REPO" rev-parse --verify "refs/heads/${TARGET_BRANCH}^{commit}" 2>/dev/null || true)',
    '  if [ -n "$BR_SHA" ] && [ "$BR_SHA" != "$BASE_SHA" ]; then OUT_SHA="$BR_SHA"; fi',
    'fi',
    'if [ -n "$OUT_SHA" ]; then',
    `  git -C "$REMOTE_REPO" update-ref ${shellQuote(outRef)} "$OUT_SHA"`,
    '  if git -C "$REMOTE_REPO" merge-base --is-ancestor "$BASE_SHA" "$OUT_SHA" 2>/dev/null; then',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" "^$BASE_SHA" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  else',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  fi',
    '  KEEP_TMP=1',
    // Leading newline: a job whose last stderr write lacked a trailing \n must not glue the marker onto it.
    `  printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_SHA_MARKER)} "$OUT_SHA" >&2`,
    'fi',
  )
  return lines.join('\n')
}

async function prepareAndShipBundle({
  host,
  repoDir,
  sha,
  baseSha,
  preflight,
  runId,
  localTmp,
  sshTimeoutMs,
  sshBin,
  scpBin,
  execCmd,
  env,
}) {
  const needSha = !preflight.hasSha
  const needBase = Boolean(baseSha && baseSha !== sha && !preflight.hasBase)
  if (!needSha && !needBase) return { hasBundle: false, hasBaseRef: false, bundleMode: 'none' }

  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const bundlePath = join(localTmp, 'in.bundle')
  const createdRefs = []
  try {
    const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
    if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
    createdRefs.push(transferRef)

    let includeBaseRef = false
    if (needBase) {
      const anc = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha], { env })
      if (anc.code !== 0) {
        const ub = await execCmd('git', ['-C', repoDir, 'update-ref', baseTransferRef, baseSha], { env })
        if (ub.code !== 0) return { error: 'bundle_failed', detail: ub.stderr || ub.error }
        createdRefs.push(baseTransferRef)
        includeBaseRef = true
      }
    }

    let prereq = null
    if (baseSha && baseSha !== sha && preflight.hasBase) {
      const anc = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha], { env })
      if (anc.code === 0) prereq = baseSha
    }
    if (!prereq && preflight.remoteHead && preflight.remoteHead !== sha) {
      const hasLocal = await execCmd('git', ['-C', repoDir, 'cat-file', '-e', `${preflight.remoteHead}^{commit}`], { env })
      if (hasLocal.code === 0) {
        const ancSha = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, sha], { env })
        let baseOk = true
        if (needBase) {
          const ancBase = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, baseSha], { env })
          baseOk = ancBase.code === 0
        }
        if (ancSha.code === 0 && baseOk) prereq = preflight.remoteHead
      }
    }

    const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
    if (prereq) bundleArgs.push(`^${prereq}`)
    bundleArgs.push(transferRef)
    if (includeBaseRef) bundleArgs.push(baseTransferRef)
    const bRes = await execCmd('git', bundleArgs, { env })
    if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const scpRes = await execCmd(
      scpBin,
      ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', bundlePath, `${host}:${preflight.remoteTmp}/in.bundle`],
      { env },
    )
    if (scpRes.code !== 0) {
      await execCmd(
        sshBin,
        ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, `rm -rf ${shellQuote(preflight.remoteTmp)}`],
        { env, timeoutMs: sshTimeoutMs + SSH_KILL_GRACE_MS },
      )
      return { error: 'scp_failed', detail: scpRes.stderr || scpRes.error }
    }
    return { hasBundle: true, hasBaseRef: includeBaseRef, bundleMode: prereq ? 'incremental' : 'full' }
  } finally {
    for (const ref of createdRefs) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', ref], { env })
    }
  }
}

/**
 * Ship a candidate commit to a remote host via git bundle + scp, run worker-gate in an isolated
 * remote worktree under remoteRepoDir (default ~/guardian-lab/repo), and fail closed on non-zero
 * gate exit. Returns fallbackLocal=true ONLY when SSH is unreachable or the remote repo is missing
 * before the gate runs.
 */
export async function runRemoteGate({
  host,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  sha,
  baseSha,
  baseRef = 'main',
  gateCmd = DEFAULT_GATE_CMD,
  forceFullGate = false,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  const loadPool = deps.loadPool ?? loadPoolConfig
  const targetRepoDir = validateRemoteRepoDir(
    resolveRemoteRepoDir({ host, remoteRepoDir, env, loadPool, defaultDir: DEFAULT_REMOTE_REPO_DIR }),
  )
  if (branch) validateBranchName(branch)
  if (baseSha) validateSha(baseSha, 'baseSha')

  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))

  let targetSha = sha
  if (!targetSha) {
    const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${branch || 'HEAD'}^{commit}`], { env })
    if (rev.code !== 0 || !rev.stdout.trim()) {
      throw new PoolConfigError(`cannot resolve commit for ${branch || 'HEAD'} in ${repoDir}`)
    }
    targetSha = rev.stdout.trim()
  }
  validateSha(targetSha, 'sha')

  const preflightRes = await sshProbe(host, buildRemotePreflightScript({ remoteRepoDir: targetRepoDir, sha: targetSha, baseSha }), { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error ?? 'ssh_preflight_failed',
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-gate-'))
  try {
    const shipped = await prepareAndShipBundle({
      host,
      repoDir,
      sha: targetSha,
      baseSha,
      preflight,
      runId,
      localTmp,
      sshTimeoutMs,
      sshBin,
      scpBin,
      execCmd,
      env,
    })
    if (shipped.error) {
      return {
        ok: false,
        exitCode: shipped.error === 'scp_failed' ? REMOTE_UNREACHABLE_EXIT_CODE : 1,
        host,
        sha: targetSha,
        ...(baseSha ? { baseSha } : {}),
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const gateScript = buildRemoteGateScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      sha: targetSha,
      baseSha,
      baseRef,
      gateCmd,
      forceFullGate,
      hasBundle: shipped.hasBundle,
      hasBaseRef: shipped.hasBaseRef,
    })
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, gateScript],
      { env, stdout, stderr },
    )
    if (runRes.code === 0) {
      return {
        ok: true,
        exitCode: 0,
        host,
        sha: targetSha,
        ...(baseSha ? { baseSha } : {}),
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'pass',
        bundleMode: shipped.bundleMode,
      }
    }
    // Fail-closed: never map an actual remote gate failure to REMOTE_UNREACHABLE_EXIT_CODE (75).
    const gateExit = !runRes.code || runRes.code === REMOTE_UNREACHABLE_EXIT_CODE ? 1 : runRes.code
    return {
      ok: false,
      exitCode: gateExit,
      host,
      sha: targetSha,
      ...(baseSha ? { baseSha } : {}),
      remoteRepoDir: targetRepoDir,
      fallbackLocal: false,
      reason: 'gate_failed',
      bundleMode: shipped.bundleMode,
      error: runRes.error,
    }
  } finally {
    rmSync(localTmp, { recursive: true, force: true })
  }
}

/**
 * Ship a local commit to a remote host via git bundle + scp, run `cmd` in an isolated worktree
 * under remoteRepoDir, and on exit 0 pull back any new branch commit(s) via git bundle into local
 * refs/heads/<branch>.
 */
export async function runRemoteJob({
  host,
  cmd,
  repoDir = process.cwd(),
  remoteRepoDir,
  branch,
  baseRef = 'HEAD',
  jobName = 'remote-job',
  jobKind = DEFAULT_JOB_KIND,
  nodeName,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  if (typeof cmd !== 'string' || !cmd.trim()) {
    throw new PoolConfigError('remote-exec requires a non-empty --cmd')
  }
  const loadPool = deps.loadPool ?? loadPoolConfig
  const targetRepoDir = validateRemoteRepoDir(
    resolveRemoteRepoDir({ host, remoteRepoDir, env, loadPool, defaultDir: DEFAULT_REMOTE_REPO_DIR }),
  )
  const destBranch = branch
    ? validateBranchName(branch)
    : validateBranchName(`kovo-remote/${String(jobName).replace(/[^A-Za-z0-9._-]/g, '_') || 'job'}`)

  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))

  const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${baseRef}^{commit}`], { env })
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve base commit for ${baseRef} in ${repoDir}`)
  }
  const baseSha = validateSha(rev.stdout.trim(), 'baseSha')

  const preflightRes = await sshProbe(host, buildRemotePreflightScript({ remoteRepoDir: targetRepoDir, sha: baseSha }), { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error ?? 'ssh_preflight_failed',
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-job-'))
  let remoteTmpKept = false
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  try {
    const shipped = await prepareAndShipBundle({
      host,
      repoDir,
      sha: baseSha,
      preflight,
      runId,
      localTmp,
      sshTimeoutMs,
      sshBin,
      scpBin,
      execCmd,
      env,
    })
    if (shipped.error) {
      return {
        ok: false,
        exitCode: shipped.error === 'scp_failed' ? REMOTE_UNREACHABLE_EXIT_CODE : 1,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }

    const poolEnv = {
      KOVO_POOL_NODE: nodeName ?? host,
      KOVO_POOL_HOST: host,
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: jobKind,
    }
    const jobScript = buildRemoteJobScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      baseSha,
      branch: branch ?? undefined,
      cmd,
      hasBundle: shipped.hasBundle,
      poolEnv,
    })
    let outSha = null
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS, '--', host, jobScript],
      {
        env,
        stdout,
        stderr,
        onStderrLine: (line) => {
          if (line.startsWith(REMOTE_OUT_SHA_MARKER)) {
            const cand = line.slice(REMOTE_OUT_SHA_MARKER.length).trim()
            if (GIT_SHA_RE.test(cand)) outSha = cand
            return true
          }
          return false
        },
      },
    )
    if (runRes.code !== 0) {
      const exitCode = !runRes.code || runRes.code === REMOTE_UNREACHABLE_EXIT_CODE ? 1 : runRes.code
      return {
        ok: false,
        exitCode,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'job_failed',
        bundleMode: shipped.bundleMode,
        error: runRes.error,
      }
    }

    if (!outSha) {
      return {
        ok: true,
        exitCode: 0,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'pass',
        bundleMode: shipped.bundleMode,
      }
    }

    remoteTmpKept = true
    const outBundle = join(localTmp, 'out.bundle')
    const pullScp = await execCmd(
      scpBin,
      ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', `${host}:${preflight.remoteTmp}/out.bundle`, outBundle],
      { env },
    )
    if (pullScp.code !== 0) {
      stderr?.write?.(`[pool-scheduler] failed to scp output bundle from ${host}: ${pullScp.stderr || pullScp.error}\n`)
      return {
        ok: false,
        exitCode: 1,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'pull_bundle_failed',
        error: pullScp.stderr || pullScp.error,
      }
    }
    const fetchRes = await execCmd(
      'git',
      ['-C', repoDir, 'fetch', '--quiet', '--no-tags', '--force', outBundle, `+refs/kovo-out/${runId}:refs/heads/${destBranch}`],
      { env },
    )
    if (fetchRes.code !== 0) {
      stderr?.write?.(`[pool-scheduler] failed to import remote branch ${destBranch} from bundle: ${fetchRes.stderr || fetchRes.error}\n`)
      return {
        ok: false,
        exitCode: 1,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: false,
        reason: 'pull_bundle_failed',
        error: fetchRes.stderr || fetchRes.error,
      }
    }
    stderr?.write?.(`[pool-scheduler] REMOTE_PULL host=${host} branch=${destBranch} sha=${outSha.slice(0, 8)}\n`)
    return {
      ok: true,
      exitCode: 0,
      host,
      baseSha,
      resultSha: outSha,
      resultBranch: destBranch,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: false,
      reason: 'pass',
      bundleMode: shipped.bundleMode,
    }
  } finally {
    if (remoteTmpKept) {
      await execCmd(
        sshBin,
        ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, `rm -rf ${shellQuote(preflight.remoteTmp)}`],
        { env, timeoutMs: sshTimeoutMs + SSH_KILL_GRACE_MS },
      )
    }
    rmSync(localTmp, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export const USAGE = `Usage:
  node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
  node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>] [--no-lease] [--dry-run]
      [--lease-pid <pid>] [--lease-ttl-ms <ms>]
  node scripts/pool-scheduler.mjs release --lease-id <id> [--json]
  node scripts/pool-scheduler.mjs gc [--node-name <name>] [--dry-run] [--json]
  node scripts/pool-scheduler.mjs remote-gate --host <host> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--sha <sha>] [--base-sha <sha>] [--base-ref <ref>] [--gate-cmd <cmd>] [--full] [--json]
  node scripts/pool-scheduler.mjs remote-exec --host <host> --cmd <cmd> [--repo <dir>] [--remote-repo <dir>]
      [--branch <ref>] [--base-ref <ref>] [--job-name <name>] [--job-kind <kind>] [--node-name <name>] [--json]

Load-aware placement across the compute pool (KOVO_COMPUTE_POOL, else
\${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, else local + kovo-worker-1).
Job kinds: ${Object.keys(JOB_PROFILES).join(', ')}.
pick records a cross-process placement lease (leaseId) in \${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json
(KOVO_POOL_LEASES_PATH overrides, KOVO_POOL_LEASES_OFF=1 disables); the lease pid defaults to the caller (ppid).
Docker kinds need >= 25 GiB free disk + room under the container ceiling; status shows the Claude usage-quota tier.
gc prunes builder cache + orphan dev.kovo.lab=1 networks/volumes on idle nodes below 45 GiB free disk.
pick exit: 0 placed, ${WAIT_EXIT_CODE} wait (pool saturated / no eligible node), ${USAGE_EXIT_CODE} usage error.
remote-gate / remote-exec exit: 0 pass, ${REMOTE_UNREACHABLE_EXIT_CODE} ssh/repo unreachable (fallback), non-zero fail-closed.
`

const CLI_CMDS = new Set(['status', 'pick', 'release', 'gc', 'remote-gate', 'remote-exec'])

export function parseCliArgs(argv) {
  const opts = {
    cmd: undefined,
    json: false,
    job: undefined,
    sshTimeoutMs: DEFAULT_SSH_TIMEOUT_MS,
    help: false,
    host: undefined,
    repoDir: undefined,
    remoteRepoDir: undefined,
    branch: undefined,
    sha: undefined,
    baseSha: undefined,
    baseRef: undefined,
    gateCmd: undefined,
    forceFullGate: false,
    execCmd: undefined,
    jobName: undefined,
    jobKind: undefined,
    nodeName: undefined,
    noLease: false,
    dryRun: false,
    leasePid: undefined,
    leaseTtlMs: undefined,
    leaseId: undefined,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const [flag, inline] = a.startsWith('--') && a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined]
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= argv.length) throw new PoolConfigError(`${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (flag === '--json') opts.json = true
    else if (flag === '--full') opts.forceFullGate = true
    else if (flag === '--no-lease') opts.noLease = true
    else if (flag === '--dry-run') opts.dryRun = true
    else if (flag === '--lease-id') opts.leaseId = take()
    else if (flag === '--lease-pid' || flag === '--lease-ttl-ms') {
      const v = take()
      if (!/^[1-9]\d{0,9}$/.test(v)) throw new PoolConfigError(`${flag} must be a positive integer (got "${v}")`)
      if (flag === '--lease-pid') opts.leasePid = Number(v)
      else opts.leaseTtlMs = Number(v)
    }
    else if (flag === '--job') opts.job = take()
    else if (flag === '--host') opts.host = take()
    else if (flag === '--repo') opts.repoDir = take()
    else if (flag === '--remote-repo') opts.remoteRepoDir = take()
    else if (flag === '--branch') opts.branch = take()
    else if (flag === '--sha') opts.sha = take()
    else if (flag === '--base-sha') opts.baseSha = take()
    else if (flag === '--base-ref') opts.baseRef = take()
    else if (flag === '--gate-cmd') opts.gateCmd = take()
    else if (flag === '--cmd') opts.execCmd = take()
    else if (flag === '--job-name') opts.jobName = take()
    else if (flag === '--job-kind') opts.jobKind = take()
    else if (flag === '--node-name') opts.nodeName = take()
    else if (flag === '--ssh-timeout-ms') {
      const v = take()
      if (!/^[1-9]\d{2,5}$/.test(v)) throw new PoolConfigError(`--ssh-timeout-ms must be 100..999999 (got "${v}")`)
      opts.sshTimeoutMs = Number(v)
    } else if (!flag.startsWith('-') && !opts.cmd && CLI_CMDS.has(flag)) opts.cmd = flag
    else throw new PoolConfigError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument "${flag}"`)
  }
  if (opts.help) return opts
  if (!opts.cmd) throw new PoolConfigError('expected a command: status | pick | release | gc | remote-gate | remote-exec')
  if (opts.cmd === 'pick') {
    if (!opts.job) throw new PoolConfigError('pick requires --job <kind>')
    resolveProfile(opts.job)
  } else if (opts.cmd === 'release') {
    if (!opts.leaseId || !/^[\w.-]{1,80}$/.test(opts.leaseId)) throw new PoolConfigError('release requires a valid --lease-id <id>')
  } else if (opts.cmd === 'remote-gate') {
    if (!opts.host || !NODE_NAME_RE.test(opts.host)) throw new PoolConfigError(`remote-gate requires a valid --host (got ${JSON.stringify(opts.host)})`)
    if (opts.remoteRepoDir) validateRemoteRepoDir(opts.remoteRepoDir)
    if (opts.sha) validateSha(opts.sha, 'sha')
    if (opts.baseSha) validateSha(opts.baseSha, 'baseSha')
    if (opts.branch) validateBranchName(opts.branch)
  } else if (opts.cmd === 'remote-exec') {
    if (!opts.host || !NODE_NAME_RE.test(opts.host)) throw new PoolConfigError(`remote-exec requires a valid --host (got ${JSON.stringify(opts.host)})`)
    if (!opts.execCmd || !opts.execCmd.trim()) throw new PoolConfigError('remote-exec requires --cmd <shell command>')
    if (opts.remoteRepoDir) validateRemoteRepoDir(opts.remoteRepoDir)
    if (opts.branch) validateBranchName(opts.branch)
    if (opts.jobKind) resolveProfile(opts.jobKind)
  }
  return opts
}

const pct = (r) => (r == null ? '-' : `${Math.round(r * 100)}%`)

/** Text status table + per-job-kind recommendation. */
export function formatStatus(state, inflightByNode = {}, { lastPlacedAt = {}, activeLeases } = {}) {
  const head = ['NODE', 'STATE', 'LOAD1/5', 'CORES', 'FREE_RAM', 'HEADROOM', 'HEAVY', 'DISK', 'CTRS', 'CAPS']
  const rows = state.nodes.map((n) => {
    if (!n.online) return [n.name, `offline(${n.offlineReason ?? '?'})`, '-', '-', '-', '-', '-', '-', '-', '-']
    const h = computeHeadroom(n, inflightByNode[n.name])
    const caps = [n.hasClaude && 'claude', n.hasDocker && 'docker', n.hasKvm && 'kvm'].filter(Boolean).join(',') || '-'
    return [
      n.name,
      n.interactive ? 'online(interactive)' : 'online(headless)',
      `${n.load1.toFixed(2)}/${n.load5.toFixed(2)}`,
      String(n.nproc),
      `${(n.memAvailKb / KB_PER_GB).toFixed(1)}/${(n.memTotalKb / KB_PER_GB).toFixed(1)}G`,
      `${pct(h.effectiveFreeRatio)} (cpu ${pct(h.freeCpuRatio)} ram ${pct(h.freeRamRatio)})`,
      n.heavyProcs ? String(n.heavyProcs.total) : '-',
      Number.isFinite(n.diskAvailGb) ? `${Math.round(n.diskAvailGb)}G` : '-',
      Number.isFinite(n.activeContainers) ? String(n.activeContainers) : '-',
      caps,
    ]
  })
  const widths = head.map((h, c) => Math.max(h.length, ...rows.map((r) => r[c].length)))
  const fmt = (r) => r.map((cell, c) => cell.padEnd(widths[c])).join('  ').trimEnd()
  const leaseLine = activeLeases == null ? [] : [`active cross-process leases: ${activeLeases}`]
  const out = [fmt(head), ...rows.map(fmt), ...leaseLine, '', 'next placement per job kind:']
  for (const kind of Object.keys(JOB_PROFILES)) {
    const d = selectNode(state, kind, inflightByNode, { lastPlacedAt })
    out.push(`  ${kind.padEnd(14)} ${d.action === 'place' ? `${d.node} (headroom ${pct(d.effectiveFreeRatio)})` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}`}`)
  }
  return `${out.join('\n')}\n`
}

/** Live cross-process leases folded into inflightByNode (empty when disabled or the ledger is unreadable). */
function readLeaseView() {
  if (leasesDisabled()) return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {} }
  try {
    const { leases, lastPlacedAt } = readLeaseSnapshot()
    const inflightByNode = leasesToInflight(leases, Date.now(), { weight: inflightWeight })
    return { inflightByNode, activeLeases: leases.length, lastPlacedAt }
  } catch (err) {
    process.stderr.write(`[pool-scheduler] warn: pool-leases unreadable (${err?.message ?? err}); status ignores leases\n`)
    return { inflightByNode: {}, activeLeases: 0, lastPlacedAt: {} }
  }
}

/**
 * `pick`: fold live cross-process leases into in-flight load, select, and record this placement's
 * lease in ONE locked transaction. `--dry-run` / `--no-lease` select against leases without recording.
 */
export function pickWithLeases(state, { job, dryRun = false, noLease = false, leasePid, leaseTtlMs: ttlOverride } = {}, leaseOpts = {}) {
  const prof = resolveProfile(job)
  const select = ({ inflightByNode, lastPlacedAt }) => selectNode(state, job, inflightByNode, { lastPlacedAt })
  const lease = dryRun || noLease
    ? null
    : () => ({ jobKind: job, pid: leasePid ?? process.ppid, ttlMs: ttlOverride ?? leaseTtlMs(job), cores: prof.cores, ramGb: prof.ramGb })
  try {
    return transactPlacement({ select, lease, weight: inflightWeight, ...leaseOpts })
  } catch (err) {
    // The ledger is advisory: a busy/unwritable lock never blocks placement.
    process.stderr.write(`[pool-scheduler] warn: pool-leases unavailable (${err?.message ?? err}); placing without a lease\n`)
    return { decision: selectNode(state, job), lease: null, activeLeases: 0 }
  }
}

async function main() {
  let opts
  let nodes
  try {
    opts = parseCliArgs(process.argv.slice(2))
    if (opts.help) {
      process.stdout.write(USAGE)
      return
    }
    if (opts.cmd === 'status' || opts.cmd === 'pick' || opts.cmd === 'gc') {
      nodes = loadPoolConfig()
    }
  } catch (err) {
    if (err instanceof PoolConfigError) {
      process.stderr.write(`[pool-scheduler] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.cmd === 'remote-gate') {
    const res = await runRemoteGate({
      host: opts.host,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      sha: opts.sha,
      baseSha: opts.baseSha,
      baseRef: opts.baseRef,
      gateCmd: opts.gateCmd,
      forceFullGate: opts.forceFullGate,
      sshTimeoutMs: opts.sshTimeoutMs,
      stdout: opts.json ? process.stderr : process.stdout,
      stderr: process.stderr,
    })
    if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
    process.exitCode = res.exitCode
    return
  }
  if (opts.cmd === 'remote-exec') {
    const res = await runRemoteJob({
      host: opts.host,
      cmd: opts.execCmd,
      repoDir: opts.repoDir ? resolve(opts.repoDir) : process.cwd(),
      remoteRepoDir: opts.remoteRepoDir,
      branch: opts.branch,
      baseRef: opts.baseRef,
      jobName: opts.jobName,
      jobKind: opts.jobKind,
      nodeName: opts.nodeName,
      sshTimeoutMs: opts.sshTimeoutMs,
      stdout: opts.json ? process.stderr : process.stdout,
      stderr: process.stderr,
    })
    if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
    process.exitCode = res.exitCode
    return
  }
  if (opts.cmd === 'release') {
    const released = releasePlacementLease(opts.leaseId)
    const text = opts.json ? JSON.stringify({ leaseId: opts.leaseId, released }) : released ? 'released' : 'not_found'
    process.stdout.write(`${text}\n`)
    return
  }
  const state = await probePool({ nodes, sshTimeoutMs: opts.sshTimeoutMs })
  if (opts.cmd === 'gc') {
    const leases = leasesDisabled() ? [] : readLeaseSnapshot().leases
    const gc = await gcPool(state, leases, { exec: sshExec, dryRun: opts.dryRun, only: opts.nodeName })
    const line = (r) => `${r.node} ${r.action} ${r.reason}${r.result ? ` ok=${r.result.ok} after=${r.result.diskAfterGb ?? '-'}G` : ''}`
    process.stdout.write(opts.json ? `${JSON.stringify({ gc })}\n` : `${gc.map(line).join('\n')}\n`)
    return
  }
  if (opts.cmd === 'status') {
    const { inflightByNode, activeLeases, lastPlacedAt } = readLeaseView()
    const usageQuota = readUsageQuota()
    if (opts.json) {
      const recommend = (k) => [k, selectNode(state, k, inflightByNode, { lastPlacedAt })]
      const recommendations = Object.fromEntries(Object.keys(JOB_PROFILES).map(recommend))
      const withTier = state.nodes.map((n) => ({ ...n, usageQuotaTier: usageQuota.tier }))
      const nodesOut = withTier.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n, inflightByNode[n.name]) } : n))
      const out = { probedAt: state.probedAt, minHeadroom: MIN_HEADROOM, activeLeases, usageQuota, nodes: nodesOut, recommendations }
      process.stdout.write(`${JSON.stringify(out)}\n`)
    } else {
      process.stdout.write(formatStatus(state, inflightByNode, { lastPlacedAt, activeLeases }))
      process.stdout.write(`claude usage-quota tier: ${usageQuota.tier} (weekly ${usageQuota.weeklyPct ?? '-'}%, source ${usageQuota.source})\n`)
    }
    return
  }
  const { decision: d, lease } = pickWithLeases(state, opts)
  if (opts.json) process.stdout.write(`${JSON.stringify({ job: opts.job, ...d, ...(lease ? { leaseId: lease.id } : {}) })}\n`)
  else process.stdout.write(d.action === 'place' ? `${d.node}\n` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}\n`)
  if (d.action !== 'place') process.exitCode = WAIT_EXIT_CODE
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-scheduler] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
