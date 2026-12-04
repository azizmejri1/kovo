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
 *    `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavyProcs]`.
 *    A timeout or error marks the node `offline` and never throws.
 *
 * Placement (`selectNode`):
 *  - reserve: interactive nodes (`local`) keep 25% of cores + 16 GiB RAM for the desktop, IDE,
 *    browser, and other rooms. Headless nodes keep 15% of cores + 6 GiB (up to 85% utilization).
 *  - effectiveFreeRatio = min(freeCpuRatio, freeRamRatio) after subtracting BOTH the live load1 /
 *    used RAM AND the predicted cost of jobs already in flight on that node.
 *  - filter: online + capabilities (requiresClaude / requiresDocker / requiresKvm) + the job fits in
 *    the free cores/RAM (clamped to node capacity, so an oversized job still runs on an idle node).
 *  - pick the highest effectiveFreeRatio. If every capable node is below MIN_HEADROOM (15%), return
 *    { action: 'wait', reason: 'pool_saturated', bestHeadroom }. That is admission backpressure.
 *
 * CLI:
 *   node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
 *   node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>]
 *     (exit 0 = placed, 3 = wait / no eligible node, 2 = usage error)
 *
 * Zero dependencies.
 */

import { execFile, spawn } from 'node:child_process'
import { accessSync, constants as fsConstants, existsSync, readFileSync } from 'node:fs'
import { cpus, freemem, homedir, loadavg, totalmem } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const USAGE_EXIT_CODE = 2
export const WAIT_EXIT_CODE = 3
export const MIN_HEADROOM = 0.15
export const DEFAULT_SSH_TIMEOUT_MS = 3000
/** Remote probe hard kill = ssh timeout + this grace (ConnectTimeout only bounds the TCP connect). */
export const SSH_KILL_GRACE_MS = 2000
/** A job's predicted cost counts in full until load1 / MemAvailable catch up with it ... */
export const INFLIGHT_RAMP_MS = 60_000
/** ... then fades to this share, which stays reserved for its bursts (no double counting). */
export const INFLIGHT_RESIDUAL = 0.5
const KB_PER_GB = 1024 * 1024

export const RESERVES = Object.freeze({
  interactive: Object.freeze({ coresRatio: 0.25, ramGb: 16 }),
  headless: Object.freeze({ coresRatio: 0.15, ramGb: 6 }),
})

const profile = (cores, burstCores, ramGb, caps = {}) =>
  Object.freeze({ cores, burstCores, ramGb, requiresClaude: false, requiresDocker: false, requiresKvm: false, ...caps })

/** Predicted per-job cost. `cores` is the sustained reservation; `burstCores` is informational. */
export const JOB_PROFILES = Object.freeze({
  'coding-worker': profile(2, 4, 4, { requiresClaude: true }),
  'merge-gate': profile(8, 12, 8),
  'worker-gate': profile(8, 12, 8),
  tsc: profile(2, 4, 8),
  'docker-build': profile(6, 8, 8, { requiresDocker: true }),
  'bench-scan': profile(6, 8, 10, { requiresDocker: true }),
  'warm-farm': profile(4, 8, 12, { requiresDocker: true }),
  'kvm-cert': profile(12, 16, 16, { requiresKvm: true }),
  generic: profile(1, 2, 1),
})
export const DEFAULT_JOB_KIND = 'generic'

export const DEFAULT_POOL = Object.freeze([
  Object.freeze({ name: 'local', local: true, interactive: true }),
  Object.freeze({ name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false }),
])

export class PoolConfigError extends Error {}

const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/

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
  return {
    name: raw.name,
    local,
    ...(host ? { host } : {}),
    interactive: typeof raw.interactive === 'boolean' ? raw.interactive : local,
    ...(ratio !== undefined ? { reserveCoresRatio: ratio } : {}),
    ...(ram !== undefined ? { reserveRamGb: ram } : {}),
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
})

/** Count active heavy processes from `ps -eo args=` output (chromium helpers with --type= skipped). */
export function countHeavyProcesses(psText) {
  const counts = { tsc: 0, nodeTest: 0, docker: 0, chromium: 0, claude: 0, total: 0 }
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

/** Probe this host. deps: { env, readFile, loadavg, cpuCount, ps, exists, totalmem, freemem }. */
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
    ...(mem.probeNote ? { probeNote: mem.probeNote } : {}),
  }
}

/**
 * Remote probe script (POSIX sh, read-only). The KOVO_POOL_PROBE marker keeps the probe's own
 * command line out of the heavy-process count.
 */
export const REMOTE_PROBE_SCRIPT = [
  'KOVO_POOL_PROBE=1',
  'read l1 l5 _r < /proc/loadavg',
  'n=$(nproc)',
  "t=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)",
  "a=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)",
  'c=0; { command -v claude || [ -x "$HOME/.local/bin/claude" ]; } >/dev/null 2>&1 && c=1',
  'd=0; command -v docker >/dev/null 2>&1 && d=1',
  'k=0; [ -e /dev/kvm ] && k=1',
  "h=$(ps -eo args= 2>/dev/null | awk '/KOVO_POOL_PROBE/{next} /(^|\\/)(tsc|docker|docker-compose|buildkitd|chromium|chrome|claude)( |$)|--test( |$)/{n++} END{print n+0}')",
  'echo "$l1 $l5 $n $t $a $c $d $k $h"',
].join('; ')

/** Parse `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker [hasKvm heavyProcs]`. */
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
  }
}

/** Run ssh with a hard timeout. Resolves { code, stdout, error } and never rejects. */
export function sshExec(host, script, { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS } = {}) {
  return new Promise((r) => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child
    try {
      child = spawn('ssh', ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, script], { stdio: ['ignore', 'pipe', 'ignore'] })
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

/** Headroom of one node after its reserve, live load, and predicted in-flight cost ({ cores, ramGb }). */
export function computeHeadroom(node, inflight = {}) {
  const reserve = reserveFor(node)
  const inflightCores = inflight.cores ?? 0
  const inflightRamGb = inflight.ramGb ?? 0
  const usableCores = node.nproc * (1 - reserve.coresRatio)
  const freeCores = usableCores - (node.load1 ?? 0) - inflightCores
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
    freeCpuRatio: round(freeCpuRatio),
    freeRamRatio: round(freeRamRatio),
    effectiveFreeRatio: round(Math.min(freeCpuRatio, freeRamRatio)),
  }
}

function capable(node, prof) {
  if (!node.online) return 'offline'
  if (prof.requiresClaude && !node.hasClaude) return 'requires_claude'
  if (prof.requiresDocker && !node.hasDocker) return 'requires_docker'
  if (prof.requiresKvm && !node.hasKvm) return 'requires_kvm'
  return null
}

/**
 * Pick the node for one job. `poolState` is probePool()'s result (or its `nodes` array);
 * `inflightByNode` maps node name -> { cores, ramGb } already scheduled there (see inflightLoad).
 * Returns { action: 'place', node, ... } or { action: 'wait', reason, bestHeadroom, bestNode, ... }.
 */
export function selectNode(poolState, jobKind = DEFAULT_JOB_KIND, inflightByNode = {}, { minHeadroom = MIN_HEADROOM } = {}) {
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
    const h = computeHeadroom(node, inflightByNode[node.name])
    const fits = h.freeCores >= Math.min(prof.cores, h.usableCores) && h.freeRamGb >= Math.min(prof.ramGb, h.usableRamGb)
    rows.push({ node, order, h, eligible: fits && h.effectiveFreeRatio >= minHeadroom })
  })
  if (rows.length === 0) return { action: 'wait', reason: 'no_eligible_node', bestHeadroom: null, bestNode: null, rejected }
  rows.sort((a, b) => b.h.effectiveFreeRatio - a.h.effectiveFreeRatio || a.h.inflightCores - b.h.inflightCores || a.order - b.order)
  const best = rows.find((r) => r.eligible)
  if (!best) {
    return { action: 'wait', reason: 'pool_saturated', bestHeadroom: rows[0].h.effectiveFreeRatio, bestNode: rows[0].node.name, rejected }
  }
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
// CLI
// ---------------------------------------------------------------------------------------------

export const USAGE = `Usage:
  node scripts/pool-scheduler.mjs status [--json] [--ssh-timeout-ms <ms>]
  node scripts/pool-scheduler.mjs pick --job <kind> [--json] [--ssh-timeout-ms <ms>]

Load-aware placement across the compute pool (KOVO_COMPUTE_POOL, else
\${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, else local + kovo-worker-1).
Job kinds: ${Object.keys(JOB_PROFILES).join(', ')}.
pick exit: 0 placed, ${WAIT_EXIT_CODE} wait (pool saturated / no eligible node), ${USAGE_EXIT_CODE} usage error.
`

export function parseCliArgs(argv) {
  const opts = { cmd: undefined, json: false, job: undefined, sshTimeoutMs: DEFAULT_SSH_TIMEOUT_MS, help: false }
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
    else if (flag === '--job') opts.job = take()
    else if (flag === '--ssh-timeout-ms') {
      const v = take()
      if (!/^[1-9]\d{2,5}$/.test(v)) throw new PoolConfigError(`--ssh-timeout-ms must be 100..999999 (got "${v}")`)
      opts.sshTimeoutMs = Number(v)
    } else if (!flag.startsWith('-') && !opts.cmd && (flag === 'status' || flag === 'pick')) opts.cmd = flag
    else throw new PoolConfigError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument "${flag}"`)
  }
  if (opts.help) return opts
  if (!opts.cmd) throw new PoolConfigError('expected a command: status | pick')
  if (opts.cmd === 'pick') {
    if (!opts.job) throw new PoolConfigError('pick requires --job <kind>')
    resolveProfile(opts.job)
  }
  return opts
}

const pct = (r) => (r == null ? '-' : `${Math.round(r * 100)}%`)

/** Text status table + per-job-kind recommendation. */
export function formatStatus(state) {
  const head = ['NODE', 'STATE', 'LOAD1/5', 'CORES', 'FREE_RAM', 'HEADROOM', 'HEAVY', 'CAPS']
  const rows = state.nodes.map((n) => {
    if (!n.online) return [n.name, `offline(${n.offlineReason ?? '?'})`, '-', '-', '-', '-', '-', '-']
    const h = computeHeadroom(n)
    const caps = [n.hasClaude && 'claude', n.hasDocker && 'docker', n.hasKvm && 'kvm'].filter(Boolean).join(',') || '-'
    return [
      n.name,
      n.interactive ? 'online(interactive)' : 'online(headless)',
      `${n.load1.toFixed(2)}/${n.load5.toFixed(2)}`,
      String(n.nproc),
      `${(n.memAvailKb / KB_PER_GB).toFixed(1)}/${(n.memTotalKb / KB_PER_GB).toFixed(1)}G`,
      `${pct(h.effectiveFreeRatio)} (cpu ${pct(h.freeCpuRatio)} ram ${pct(h.freeRamRatio)})`,
      n.heavyProcs ? String(n.heavyProcs.total) : '-',
      caps,
    ]
  })
  const widths = head.map((h, c) => Math.max(h.length, ...rows.map((r) => r[c].length)))
  const fmt = (r) => r.map((cell, c) => cell.padEnd(widths[c])).join('  ').trimEnd()
  const out = [fmt(head), ...rows.map(fmt), '', 'next placement per job kind:']
  for (const kind of Object.keys(JOB_PROFILES)) {
    const d = selectNode(state, kind)
    out.push(`  ${kind.padEnd(14)} ${d.action === 'place' ? `${d.node} (headroom ${pct(d.effectiveFreeRatio)})` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}`}`)
  }
  return `${out.join('\n')}\n`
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
    nodes = loadPoolConfig()
  } catch (err) {
    if (err instanceof PoolConfigError) {
      process.stderr.write(`[pool-scheduler] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  const state = await probePool({ nodes, sshTimeoutMs: opts.sshTimeoutMs })
  if (opts.cmd === 'status') {
    if (opts.json) {
      const recommendations = Object.fromEntries(Object.keys(JOB_PROFILES).map((k) => [k, selectNode(state, k)]))
      const nodesOut = state.nodes.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n) } : n))
      process.stdout.write(`${JSON.stringify({ probedAt: state.probedAt, minHeadroom: MIN_HEADROOM, nodes: nodesOut, recommendations })}\n`)
    } else {
      process.stdout.write(formatStatus(state))
    }
    return
  }
  const d = selectNode(state, opts.job)
  if (opts.json) process.stdout.write(`${JSON.stringify({ job: opts.job, ...d })}\n`)
  else process.stdout.write(d.action === 'place' ? `${d.node}\n` : `wait ${d.reason}${d.bestNode ? ` best=${d.bestNode}:${pct(d.bestHeadroom)}` : ''}\n`)
  if (d.action !== 'place') process.exitCode = WAIT_EXIT_CODE
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-scheduler] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
