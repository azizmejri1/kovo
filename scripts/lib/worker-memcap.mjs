/**
 * Per-worker memory caps for `scripts/dispatch-worker.mjs`.
 *
 * Why: worker children inherit the room pane's cgroup. One runaway process (a 70 GB RSS node
 * test, 2026-12-03) tripped the global kernel OOM killer and systemd stopped the whole room
 * scope (OOMPolicy=stop), killing the room host and every worker it had dispatched. Each worker
 * child (claude, and the opencode fallback) now runs in its own transient user scope:
 *
 *   systemd-run --user --scope -q --unit=kovo-worker-<slug>-<ts>[-opencode] \
 *     --slice=kovo-workers.slice -p MemoryMax=<12G> -p MemorySwapMax=0 -- <cmd> <args...>
 *
 * The scope inherits OOMPolicy=stop, so a cap hit kills ONLY that worker's scope; the shared
 * `kovo-workers.slice` bounds all workers together. Scope mode exec()s the command, so the watchdog's
 * SIGTERM, stdio pipes, cwd, and env all reach the worker unchanged.
 *
 * Node-role slice caps (SLICE_CAPS): the slice totals depend on the node role (`nodeRole`: the
 * `KOVO_POOL_NODE` pool node's `interactive` flag; unknown/unset -> `local`, the tighter caps):
 *   local    (interactive desktop): kovo-workers.slice 48G / CPUQuota 1800%, kovo-gates.slice 24G / 1200%
 *   headless (pool worker node)   : kovo-workers.slice 56G / CPUQuota 2600%, kovo-gates.slice 48G / 4800%
 * Slice caps are set on the slice unit itself (`systemctl --user set-property --runtime`, `applySliceCaps`,
 * best-effort, one structured stderr line on failure). `KOVO_WORKERS_MEM_MAX` still overrides the worker
 * slice MemoryMax. `scripts/worker-gate.sh` re-execs the gate in `kovo-gates.slice` through this module's
 * CLI: `node scripts/lib/worker-memcap.mjs gate-slice-argv` prints the `systemd-run` slice argv (one per
 * line, exit 0) or the unavailability reason (exit 3).
 *
 * Cap kills are detected from the unit (`Result=oom-kill`, kept because failed units linger until
 * `reset-failed`) or, as a fallback, a SIGKILL/137 exit with MemoryPeak within 5% of MemoryMax.
 * MemoryPeak of a cleanly exited scope is gone with its unit, so a tracker samples the scope's
 * cgroup `memory.peak` while the worker runs.
 *
 * Zero dependencies; every system call goes through an injectable `run(cmd, args)` (spawnSync
 * shape) so tests drive it with fake `systemd-run` / `systemctl` binaries on PATH.
 */

import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { DEFAULT_POOL } from './pool-profiles.mjs'

export const WORKERS_SLICE = 'kovo-workers.slice'
export const DEFAULT_WORKER_MEM_MAX = '12G'
export const HEAVY_WORKER_MEM_MAX = '32G'
export const GATES_SLICE = 'kovo-gates.slice'
/** Per node-role slice totals (systemd property syntax). `local` = interactive desktop (tighter). */
export const SLICE_CAPS = Object.freeze({
  local: Object.freeze({
    workers: Object.freeze({ slice: WORKERS_SLICE, MemoryMax: '48G', CPUQuota: '1800%' }),
    gates: Object.freeze({ slice: GATES_SLICE, MemoryMax: '24G', CPUQuota: '1200%' }),
  }),
  headless: Object.freeze({
    workers: Object.freeze({ slice: WORKERS_SLICE, MemoryMax: '56G', CPUQuota: '2600%' }),
    gates: Object.freeze({ slice: GATES_SLICE, MemoryMax: '48G', CPUQuota: '4800%' }),
  }),
})
export const MEM_TIERS = Object.freeze(['standard', 'heavy'])
export const OOM_EXIT_CODE = 137
export const UNIT_PREFIX = 'kovo-worker-'
/** A SIGKILL exit counts as a cap kill when MemoryPeak >= this fraction of MemoryMax. */
export const OOM_PEAK_RATIO = 0.95
export const PEAK_SAMPLE_MS = 10_000
export const CGROUP_ROOT = '/sys/fs/cgroup'

const SIZE_UNITS = { '': 1, B: 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 }
const SIZE_RE = /^(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?$/i

/** systemd-style size (1024-based K/M/G/T, optional `B`/`iB`) -> bytes; null when invalid or 0. */
export function parseMemSize(value) {
  if (typeof value === 'number') return Number.isFinite(value) && value > 0 ? Math.floor(value) : null
  const m = SIZE_RE.exec(String(value ?? '').trim())
  if (!m) return null
  const bytes = Math.floor(Number(m[1]) * SIZE_UNITS[m[2].toUpperCase()])
  return bytes > 0 ? bytes : null
}

/** True when `KOVO_WORKER_MEM_CAP` turns capping off. */
function capDisabledByEnv(env) {
  return /^(?:0|false|off|no)$/i.test(String(env?.KOVO_WORKER_MEM_CAP ?? '').trim())
}

/** Under `node --test` no real scope/slice is touched unless `KOVO_WORKER_MEM_CAP=1`. */
function hermeticTest(env) {
  return Boolean(env?.NODE_TEST_CONTEXT) && String(env?.KOVO_WORKER_MEM_CAP ?? '').trim() !== '1'
}

/**
 * Node role from `KOVO_POOL_NODE` (set on pool-placed jobs) looked up in the pool registry
 * (default DEFAULT_POOL; the gate CLI passes `loadPoolConfig()`): `interactive` (or `local` with
 * `interactive` unset) -> 'local', else 'headless'. Unknown/unset node -> 'local' (tighter caps).
 */
export function nodeRole(env = process.env, registry = DEFAULT_POOL) {
  const name = String(env?.KOVO_POOL_NODE ?? '').trim()
  const node = name && Array.isArray(registry) ? registry.find((n) => n?.name === name) : undefined
  if (!node) return 'local'
  return (node.interactive ?? node.local) ? 'local' : 'headless'
}

/** `SLICE_CAPS[role][kind]` (`kind`: 'workers' | 'gates'). Throws on an unknown kind/role. */
export function sliceCaps(kind, role) {
  const caps = SLICE_CAPS[role]?.[kind]
  if (!caps) throw new Error(`unknown slice kind/role ${JSON.stringify(kind)}/${JSON.stringify(role)}`)
  return caps
}

/** `systemd-run --user --scope` argv fragment placing a scope in the role-capped slice (pure). */
export function systemdSliceArgs(kind, role) {
  const caps = sliceCaps(kind, role)
  return [`--slice=${caps.slice}`, '-p', `MemoryMax=${caps.MemoryMax}`, '-p', `CPUQuota=${caps.CPUQuota}`]
}

/**
 * Resolve the cap config (pure). Precedence for the per-worker cap:
 * `--mem-max` > `--mem-tier heavy` (32G) > `KOVO_WORKER_MEM_MAX` > 12G.
 * Slice total: `KOVO_WORKERS_MEM_MAX` > SLICE_CAPS[nodeRole].workers (48G local / 56G headless);
 * the slice CPUQuota always comes from the role. `KOVO_WORKER_MEM_CAP=0` disables everything.
 * Under `node --test` capping is off unless `KOVO_WORKER_MEM_CAP=1` (tests never create real scopes).
 * Throws `Error` with a usage message on an invalid size (callers wrap it as a usage error).
 */
export function resolveMemCapConfig({ memMax, memTier } = {}, env = process.env, { registry = DEFAULT_POOL } = {}) {
  if (memTier !== undefined && !MEM_TIERS.includes(memTier)) {
    throw new Error(`invalid --mem-tier "${memTier}" (expected one of: ${MEM_TIERS.join(', ')})`)
  }
  let size
  let source
  if (memMax !== undefined) [size, source] = [memMax, '--mem-max']
  else if (memTier === 'heavy') [size, source] = [HEAVY_WORKER_MEM_MAX, '--mem-tier heavy']
  else if (env?.KOVO_WORKER_MEM_MAX?.trim()) [size, source] = [env.KOVO_WORKER_MEM_MAX.trim(), 'KOVO_WORKER_MEM_MAX']
  else [size, source] = [DEFAULT_WORKER_MEM_MAX, 'default']
  const memMaxBytes = parseMemSize(size)
  if (memMaxBytes === null) throw new Error(`invalid ${source} "${size}" (expected a size like 12G, 4096M)`)
  const role = nodeRole(env, registry)
  const roleCaps = sliceCaps('workers', role)
  const sliceRaw = env?.KOVO_WORKERS_MEM_MAX?.trim() || roleCaps.MemoryMax
  const sliceMaxBytes = parseMemSize(sliceRaw)
  if (sliceMaxBytes === null) throw new Error(`invalid KOVO_WORKERS_MEM_MAX "${sliceRaw}" (expected a size like 64G)`)
  const base = {
    memMax: String(size).trim(),
    memMaxBytes,
    source,
    memTier: memTier ?? 'standard',
    sliceMax: sliceRaw,
    sliceMaxBytes,
    sliceMaxExplicit: Boolean(env?.KOVO_WORKERS_MEM_MAX?.trim()),
    sliceCpuQuota: roleCaps.CPUQuota,
    slice: roleCaps.slice,
    role,
  }
  if (capDisabledByEnv(env)) return { ...base, enabled: false, reason: 'disabled:KOVO_WORKER_MEM_CAP=0' }
  if (hermeticTest(env)) return { ...base, enabled: false, reason: 'disabled:hermetic-test' }
  return { ...base, enabled: true, reason: null }
}

/** `run(cmd, args)` default: spawnSync with the dispatch env (so PATH-resolved fakes work in tests). */
export function makeSystemRunner(env = process.env) {
  return (cmd, args) => spawnSync(cmd, args, { encoding: 'utf8', env, timeout: 10_000 })
}

/** Parse `systemctl show` `Key=Value` lines. */
export function parseShowOutput(text) {
  const out = {}
  for (const line of String(text ?? '').split('\n')) {
    const eq = line.indexOf('=')
    if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim()
  }
  return out
}

function failReason(r, what) {
  if (r?.error) return `${what}:${r.error.code ?? r.error.message}`
  return `${what}:exit-${r?.status ?? 'signal'}`
}

function logSliceLine(line) {
  process.stderr.write(`${line}\n`)
}

/**
 * Best-effort `systemctl --user set-property --runtime <slice> MemoryMax=.. CPUQuota=..` for the role caps.
 * `memoryMax` / `cpuQuota` override the SLICE_CAPS value; `null` omits that property. Never throws:
 * returns `{ ok, reason, slice }` and, on failure, writes one structured `slice_caps_failed` line via `log`
 * (`log: null` = the caller reports `reason` itself).
 */
export function applySliceCaps(kind, role, { run = makeSystemRunner(), memoryMax, cpuQuota, log = logSliceLine } = {}) {
  const fail = (reason, slice = null) => {
    log?.(`worker-memcap: slice_caps_failed ${JSON.stringify({ slice, kind, role, reason })}`)
    return { ok: false, reason, slice }
  }
  let caps
  try {
    caps = sliceCaps(kind, role)
  } catch (err) {
    return fail(`invalid:${err?.message ?? err}`)
  }
  const props = []
  if (memoryMax !== null) props.push(`MemoryMax=${memoryMax ?? caps.MemoryMax}`)
  if (cpuQuota !== null) props.push(`CPUQuota=${cpuQuota ?? caps.CPUQuota}`)
  if (props.length === 0) return { ok: true, reason: null, slice: caps.slice }
  let r
  try {
    r = run('systemctl', ['--user', 'set-property', '--runtime', caps.slice, ...props])
  } catch (err) {
    r = { status: null, error: err }
  }
  if (r?.error || r?.status !== 0) return fail(failReason(r, 'slice-set-property'), caps.slice)
  return { ok: true, reason: null, slice: caps.slice }
}

/**
 * Probe for a usable `systemd-run --user` and make sure the shared slice is capped (role caps via
 * `applySliceCaps`). MemoryMax is set when absent or when `KOVO_WORKERS_MEM_MAX` differs; CPUQuota when
 * systemd reports the slice uncapped (`CPUQuotaPerSecUSec=infinity`; an unreported key is left alone).
 * Returns `{ available, reason, sliceSet }`. `apply: false` (dry-run) never mutates the slice.
 */
export function probeSystemdScope({ config, run, platform = process.platform, apply = true }) {
  if (platform !== 'linux') return { available: false, reason: `platform:${platform}`, sliceSet: false }
  const ver = run('systemd-run', ['--version'])
  if (ver?.error || ver?.status !== 0) return { available: false, reason: failReason(ver, 'systemd-run'), sliceSet: false }
  const show = run('systemctl', ['--user', 'show', config.slice, '-p', 'MemoryMax', '-p', 'CPUQuotaPerSecUSec'])
  if (show?.error || show?.status !== 0) return { available: false, reason: failReason(show, 'systemctl-user-bus'), sliceSet: false }
  const props = parseShowOutput(show.stdout)
  const current = props.MemoryMax ?? ''
  const currentBytes = parseMemSize(current)
  const absent = currentBytes === null // `infinity` / empty / unset
  const memNeedsSet = absent || (config.sliceMaxExplicit && currentBytes !== config.sliceMaxBytes)
  const cpuNeedsSet = Boolean(config.sliceCpuQuota) && props.CPUQuotaPerSecUSec === 'infinity'
  const needsSet = memNeedsSet || cpuNeedsSet
  if (!needsSet || !apply) return { available: true, reason: null, sliceSet: false, sliceNeedsSet: needsSet, sliceCurrent: current || null }
  const set = applySliceCaps('workers', config.role ?? 'local', {
    run,
    memoryMax: memNeedsSet ? config.sliceMaxBytes : null,
    cpuQuota: cpuNeedsSet ? config.sliceCpuQuota : null,
    log: null, // createMemCap warns with the reason
  })
  if (!set.ok) return { available: true, reason: null, sliceSet: false, sliceWarning: set.reason }
  return { available: true, reason: null, sliceSet: true }
}

/**
 * Gate slice plan for `scripts/worker-gate.sh`: caps `kovo-gates.slice` for the node role (best-effort),
 * then proves a scope can be created there (`systemd-run --user --scope ... -- true`).
 * Returns `{ ok, role, reason, argv }`; `argv` = `systemdSliceArgs('gates', role)` when ok.
 */
export function resolveGateSlice({
  env = process.env,
  run = makeSystemRunner(env),
  platform = process.platform,
  registry = DEFAULT_POOL,
} = {}) {
  const role = nodeRole(env, registry)
  if (hermeticTest(env)) return { ok: false, role, reason: 'disabled:hermetic-test', argv: [] }
  if (platform !== 'linux') return { ok: false, role, reason: `platform:${platform}`, argv: [] }
  const argv = systemdSliceArgs('gates', role)
  applySliceCaps('gates', role, { run })
  const probe = run('systemd-run', ['--user', '--scope', '--quiet', '--collect', ...argv, '--', 'true'])
  if (probe?.error || probe?.status !== 0) return { ok: false, role, reason: failReason(probe, 'systemd-run-scope'), argv: [] }
  return { ok: true, role, reason: null, argv }
}

function compactTs(now) {
  return new Date(now).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
}

/** `kovo-worker-<branch-or-worktree-slug>-<ts>-<pid>[-<role>]` (valid systemd unit name, no `.scope`). */
export function buildUnitName({ branch, worktree, now = Date.now(), pid = process.pid, role } = {}) {
  const label = branch && branch !== 'HEAD' ? String(branch).replace(/^agents\//, '') : basename(String(worktree ?? 'worker'))
  const slug = label.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'worker'
  return `${UNIT_PREFIX}${slug}-${compactTs(now)}-${pid}${role ? `-${role}` : ''}`
}

/** argv for `systemd-run --user --scope` around `command args...` (pure). */
export function buildScopeArgs({ unit, config, command, args = [] }) {
  return [
    '--user', '--scope', '-q',
    `--unit=${unit}`,
    `--slice=${config.slice}`,
    '-p', `MemoryMax=${config.memMaxBytes}`,
    '-p', 'MemorySwapMax=0',
    '--', command, ...args,
  ]
}

/** Wrap an invocation `{ command, args, ... }` into its capped scope (pure). */
export function wrapInvocation(inv, { unit, config, systemdRunBin = 'systemd-run' }) {
  return { ...inv, command: systemdRunBin, args: buildScopeArgs({ unit, config, command: inv.command, args: inv.args }), unit, inner: { command: inv.command, args: inv.args } }
}

/**
 * Classify a finished scope. `show` = parsed `systemctl show` of the unit (may be empty);
 * `polledPeak` = max sampled cgroup memory.peak. Pure.
 */
export function classifyScopeExit({ show = {}, exitCode = null, signal = null, polledPeak = null, config }) {
  const showPeak = /^\d+$/.test(show.MemoryPeak ?? '') ? Number(show.MemoryPeak) : null
  const memPeak = [showPeak, polledPeak].filter((v) => typeof v === 'number' && Number.isFinite(v)).reduce((a, b) => Math.max(a, b), -1)
  const peak = memPeak >= 0 ? memPeak : null
  const killed = signal === 'SIGKILL' || exitCode === OOM_EXIT_CODE
  let oom = false
  let evidence = null
  if (show.Result === 'oom-kill') {
    oom = true
    evidence = 'result:oom-kill'
  } else if (killed && peak !== null && config?.memMaxBytes && peak >= config.memMaxBytes * OOM_PEAK_RATIO) {
    oom = true
    evidence = 'sigkill+peak≈max'
  }
  return { oom, evidence, memPeak: peak, result: show.Result ?? null }
}

/**
 * Samples the scope cgroup's `memory.peak` while the worker runs (the unit — and its MemoryPeak —
 * is garbage-collected when a scope exits cleanly). Best-effort: every failure is ignored.
 */
export function createPeakTracker({ unit, run, readFile = (p) => readFileSync(p, 'utf8'), cgroupRoot = CGROUP_ROOT, intervalMs = PEAK_SAMPLE_MS }) {
  let cgroup = null
  let peak = null
  let timer = null
  const sample = () => {
    try {
      if (!cgroup) {
        const r = run('systemctl', ['--user', 'show', `${unit}.scope`, '-p', 'ControlGroup'])
        const cg = r?.status === 0 ? parseShowOutput(r.stdout).ControlGroup : ''
        if (!cg || !cg.startsWith('/')) return peak
        cgroup = cg
      }
      const v = Number(String(readFile(join(cgroupRoot, cgroup, 'memory.peak'))).trim())
      if (Number.isFinite(v) && v >= 0) peak = Math.max(peak ?? 0, v)
    } catch {
      // cgroup gone or unreadable: keep the last sample
    }
    return peak
  }
  return {
    start() {
      const first = setTimeout(sample, Math.min(1000, intervalMs))
      first.unref?.()
      timer = setInterval(sample, intervalMs)
      timer.unref?.()
    },
    stop() {
      if (timer) clearInterval(timer)
      timer = null
      return peak
    },
    sample,
    get peak() {
      return peak
    },
  }
}

/** Read the finished unit's Result/MemoryPeak, then `reset-failed` it so failed scopes never pile up. */
export function inspectScope({ unit, run }) {
  let show = {}
  try {
    const r = run('systemctl', ['--user', 'show', `${unit}.scope`, '-p', 'Result', '-p', 'MemoryPeak', '-p', 'ActiveState'])
    if (r?.status === 0) show = parseShowOutput(r.stdout)
  } catch {
    show = {}
  }
  if (show.ActiveState === 'failed') {
    try {
      run('systemctl', ['--user', 'reset-failed', `${unit}.scope`])
    } catch {
      // best-effort cleanup
    }
  }
  return show
}

let warnedUnavailable = false
/** Test hook: re-arm the warn-once latch. */
export function resetMemCapWarnings() {
  warnedUnavailable = false
}

/**
 * Build the dispatch-time memory-cap controller.
 * Returns `{ config, enabled, reason, wrap(inv, role) -> { inv, scope }, finish(scope, { exitCode, signal }) }`.
 * When capping is off/unavailable `wrap` is the identity and `finish` reports `{ oom: false, memPeak: null }`.
 */
export function createMemCap({ config, env = process.env, run = makeSystemRunner(env), platform = process.platform, branch, worktree, now = Date.now(), pid = process.pid, warn = () => {}, apply = true, readFile, cgroupRoot, intervalMs }) {
  let enabled = config.enabled
  let reason = config.reason
  let probe = null
  if (enabled) {
    probe = probeSystemdScope({ config, run, platform, apply })
    if (!probe.available) {
      enabled = false
      reason = `unavailable:${probe.reason}`
      if (!warnedUnavailable) {
        warnedUnavailable = true
        warn(`[dispatch-worker] warning: systemd-run --user unavailable (${probe.reason}); running worker UNCAPPED (set KOVO_WORKER_MEM_CAP=0 to silence)`)
      }
    } else if (probe.sliceWarning) {
      warn(`[dispatch-worker] warning: could not cap ${config.slice} at ${config.sliceMax} (${probe.sliceWarning}); per-worker cap still applies`)
    }
  }
  const unitFor = (role) => buildUnitName({ branch, worktree, now, pid, role })
  return {
    config,
    enabled,
    reason,
    probe,
    unitFor,
    wrap(inv, role) {
      if (!enabled) return { inv, scope: null }
      const unit = unitFor(role)
      const tracker = createPeakTracker({ unit, run, ...(readFile ? { readFile } : {}), ...(cgroupRoot ? { cgroupRoot } : {}), ...(intervalMs ? { intervalMs } : {}) })
      return { inv: wrapInvocation(inv, { unit, config }), scope: { unit, tracker } }
    },
    finish(scope, { exitCode = null, signal = null } = {}) {
      if (!scope) return { oom: false, evidence: null, memPeak: null, unit: null }
      const polledPeak = scope.tracker.stop()
      const show = inspectScope({ unit: scope.unit, run })
      return { ...classifyScopeExit({ show, exitCode, signal, polledPeak, config }), unit: scope.unit }
    },
  }
}

/** `mem_cap=` token for the DONE line. */
export function memCapToken(cap) {
  return cap?.enabled ? cap.config.memMax : 'off'
}

/** CLI: `gate-slice-argv` -> slice argv lines (exit 0) or the unavailability reason (exit 3). */
async function main(argv = process.argv.slice(2)) {
  if (argv[0] !== 'gate-slice-argv') {
    process.stderr.write('usage: node scripts/lib/worker-memcap.mjs gate-slice-argv\n')
    process.exitCode = 2
    return
  }
  let registry = DEFAULT_POOL
  try {
    const { loadPoolConfig } = await import('../pool-scheduler.mjs')
    registry = loadPoolConfig({ env: process.env })
  } catch (err) {
    process.stderr.write(`worker-memcap: pool registry unavailable (${err?.message ?? err}); using DEFAULT_POOL for the node role\n`)
  }
  const r = resolveGateSlice({ registry })
  process.stdout.write(`${r.ok ? r.argv.join('\n') : r.reason}\n`)
  process.exitCode = r.ok ? 0 : 3
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stdout.write(`cli-error:${String(err?.message ?? err).slice(0, 200)}\n`)
    process.exitCode = 3
  })
}
