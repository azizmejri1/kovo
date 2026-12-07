/**
 * pool-disk-quota: disk / container admission for Docker placements and the 3-tier Claude usage-quota gate.
 * Zero dependencies; every probe is injectable for hermetic tests.
 *
 * Disk + containers (consumed by scripts/pool-scheduler.mjs probeLocal / REMOTE_PROBE_SCRIPT / selectNode):
 *  - `diskAvailGb`: the LOWER free space of `$HOME` and `/var/lib/docker` (statfs locally, `df -Pk` remotely).
 *  - `activeContainers` / `containerRssGb`: running Docker containers counted from cgroup v2 scopes
 *    (`/sys/fs/cgroup/system.slice/docker-<id>.scope`, or the cgroupfs-driver `/sys/fs/cgroup/docker/<id>`) and
 *    their summed `memory.current`. No Docker socket access, so the probe never needs the docker group.
 *  - `dockerAdmission(node)`: a `requiresDocker` job is refused below `minFreeDiskGb` free disk (`disk_low`) or
 *    at/above the node's workload-scaled container ceiling (`containers_saturated`). Unknown readings (`null`)
 *    never refuse: an unreadable probe field is surfaced in `status --json`, not guessed.
 *
 * Usage quota (`${KOVO_STATE_DIR:-~/.config/kovo}/usage-quota.json`, the account usage snapshot):
 *  - tier `full`: Claude weekly > 25% AND 5-hour > 20% remaining -> every lane runs.
 *  - tier `priority_and_r305`: weekly 10-25% (or the 5-hour window <= 20%) -> lanes `r305-review` + `priority`.
 *  - tier `r305_only`: weekly < 10% -> only lane 0 `r305-review` (R3-05 kernel / merge reviews) runs.
 *  A window whose `resetAt` has passed counts as refreshed (100%). Only `requiresClaude` job kinds are gated:
 *  OpenRouter Flash scans (`flash-scan`) and every non-Claude kind are NEVER quota gated. A missing or
 *  unreadable snapshot resolves to `full` with `source` saying why (advisory telemetry, never a hard dependency).
 */

import { readdirSync, readFileSync, statfsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { JOB_PROFILES } from './pool-profiles.mjs'

/**
 * Pool admission limits (documented pool config, not run budgets). The container ceiling is workload-scaled:
 * `containersPerCore * nproc`, floored at `minActiveContainers` and hard-capped at `maxActiveContainersCap`
 * (48 on the 32-core pool workers). `gcBelowDiskGb` is the idle Docker GC trigger (scripts/lib/docker-node-gc.mjs).
 */
export const POOL_ADMISSION_LIMITS = Object.freeze({
  minFreeDiskGb: 25,
  gcBelowDiskGb: 45,
  containersPerCore: 1.5,
  minActiveContainers: 8,
  maxActiveContainersCap: 48,
})

const KB_PER_GB = 1024 * 1024
const BYTES_PER_GB = 1024 ** 3
const DOCKER_ROOT = '/var/lib/docker'
const CGROUP_ROOT = '/sys/fs/cgroup'
const CGROUP_SYSTEMD_SLICE = `${CGROUP_ROOT}/system.slice`
const CGROUP_DOCKER_DIR = `${CGROUP_ROOT}/docker`
const SYSTEMD_SCOPE_RE = /^docker-[0-9a-f]{64}\.scope$/
const CGROUPFS_ID_RE = /^[0-9a-f]{64}$/
const round1 = v => Math.round(v * 10) / 10

/** Workload-scaled running-container ceiling for one probed node. */
export function maxActiveContainersFor(node, limits = POOL_ADMISSION_LIMITS) {
  const scaled = Math.floor((Number(node?.nproc) || 0) * limits.containersPerCore)
  return Math.min(limits.maxActiveContainersCap, Math.max(limits.minActiveContainers, scaled))
}

/** Docker placement refusal reason for one node (null = admitted). */
export function dockerAdmission(node, limits = POOL_ADMISSION_LIMITS) {
  if (Number.isFinite(node?.diskAvailGb) && node.diskAvailGb < limits.minFreeDiskGb)
    return 'disk_low'
  if (
    Number.isFinite(node?.activeContainers) &&
    node.activeContainers >= maxActiveContainersFor(node, limits)
  ) {
    return 'containers_saturated'
  }
  return null
}

/** `fn()`, or `fallback(err)` when it throws (probe reads race container exits and absent cgroup layouts). */
function attempt(fn, fallback) {
  try {
    return fn()
  } catch (err) {
    return fallback(err)
  }
}

/** Local disk + container probe. deps: { env, statfs, readdir, readFile }. Never throws. */
export function probeLocalDiskAndContainers(deps = {}) {
  const env = deps.env ?? process.env
  const statfs = deps.statfs ?? statfsSync
  const readdir = deps.readdir ?? readdirSync
  const readFile = deps.readFile ?? (p => readFileSync(p, 'utf8'))
  // A path without a docker root (or without access) yields null; the remaining path still bounds free disk.
  const free = [env.HOME || homedir(), DOCKER_ROOT]
    .map(path =>
      attempt(
        () => statfs(path),
        () => null,
      ),
    )
    .filter(Boolean)
    .map(s => Number(s.bavail) * Number(s.bsize))
    .filter(Number.isFinite)
  const cgroupKnown = attempt(
    () => readdir(CGROUP_ROOT).length >= 0,
    () => false,
  )
  const layouts = [
    [CGROUP_SYSTEMD_SLICE, SYSTEMD_SCOPE_RE],
    [CGROUP_DOCKER_DIR, CGROUPFS_ID_RE],
  ]
  const scopes = layouts.flatMap(([dir, re]) =>
    attempt(
      () => readdir(dir),
      () => [],
    )
      .filter(name => re.test(name))
      .map(name => join(dir, name)),
  )
  // A container that exited between readdir and read no longer holds memory (reads as 0).
  const rssBytes = scopes
    .map(scope =>
      Number(
        String(
          attempt(
            () => readFile(join(scope, 'memory.current')),
            () => '0',
          ),
        ).trim(),
      ),
    )
    .reduce((sum, n) => sum + (Number.isFinite(n) ? n : 0), 0)
  return {
    diskAvailGb: free.length ? round1(Math.min(...free) / BYTES_PER_GB) : null,
    activeContainers: cgroupKnown ? scopes.length : null,
    containerRssGb: cgroupKnown ? round1(rssBytes / BYTES_PER_GB) : null,
  }
}

/**
 * POSIX sh fragment (one `;`-joinable line each) setting `dk` (free KiB, -1 unknown), `dc` (running containers,
 * -1 unknown) and `dr` (container RSS KiB) on a remote node. Appended to pool-scheduler's REMOTE_PROBE_SCRIPT.
 */
export const REMOTE_DISK_PROBE_SH = Object.freeze([
  `dk=$(df -Pk "$HOME" ${DOCKER_ROOT} 2>/dev/null | awk 'NR>1&&$4~/^[0-9]+$/{if(m==""||$4+0<m)m=$4+0}END{print (m==""?-1:m)}')`,
  `dc=-1; dr=-1; if [ -d ${CGROUP_ROOT} ]; then` +
    ' dc=0; dr=0; ' +
    `for g in ${CGROUP_SYSTEMD_SLICE}/docker-*.scope ${CGROUP_DOCKER_DIR}/*; do [ -d "$g" ] || continue; ` +
    'b=${g##*/}; b=${b#docker-}; b=${b%.scope}; [ ${#b} -eq 64 ] || continue; ' +
    'm=$(cat "$g/memory.current" 2>/dev/null || echo 0); dc=$((dc+1)); dr=$((dr+m/1024)); done; fi',
])
/** Fields REMOTE_DISK_PROBE_SH contributes to the probe line, in order. */
export const REMOTE_DISK_PROBE_FIELDS = '$dk $dc $dr'

/** Parse the remote disk/container probe fields (`[dk, dc, dr]` as numbers); unknown -> null. */
export function parseRemoteDiskFields([dk, dc, dr] = []) {
  const known = v => Number.isFinite(v) && v >= 0
  return {
    diskAvailGb: known(dk) ? round1(dk / KB_PER_GB) : null,
    activeContainers: known(dc) ? dc : null,
    containerRssGb: known(dr) ? round1(dr / KB_PER_GB) : null,
  }
}

// ---------------------------------------------------------------------------------------------
// Usage-quota gate
// ---------------------------------------------------------------------------------------------

export const USAGE_QUOTA_FILE = 'usage-quota.json'
export const QUOTA_TIERS = Object.freeze(['full', 'priority_and_r305', 'r305_only'])
export const QUOTA_THRESHOLDS = Object.freeze({
  fullWeeklyPct: 25,
  fullFiveHourPct: 20,
  priorityWeeklyPct: 10,
})
/** Dispatch lanes, most protected first: lane 0 reviews survive every tier. */
export const QUOTA_LANES = Object.freeze({ 'r305-review': 0, priority: 1, standard: 2 })
const TIER_MAX_LANE = Object.freeze({ full: 2, priority_and_r305: 1, r305_only: 0 })
const CLAUDE_GROUP_RE = /claude/i

export function usageQuotaPath(env = process.env) {
  return join(
    env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo'),
    USAGE_QUOTA_FILE,
  )
}

/** Claude remaining % per window ({ weeklyPct, fiveHourPct }) from a usage snapshot; refreshed windows read 100. */
export function claudeQuotaWindows(doc, now = Date.now()) {
  const out = { weeklyPct: null, fiveHourPct: null }
  const group = Array.isArray(doc?.groups)
    ? doc.groups.find(g => CLAUDE_GROUP_RE.test(String(g?.name ?? '')))
    : null
  const flat = Array.isArray(doc?.buckets)
    ? doc.buckets.filter(b => CLAUDE_GROUP_RE.test(String(b?.group ?? '')))
    : []
  const buckets = Array.isArray(group?.buckets) ? group.buckets : flat
  for (const b of buckets) {
    const key =
      b?.window === 'weekly' ? 'weeklyPct' : b?.window === 'five_hour' ? 'fiveHourPct' : null
    if (!key || out[key] != null || !Number.isFinite(b.remainingPct)) continue
    const resetAt = Date.parse(b.resetAt ?? '')
    out[key] = Number.isFinite(resetAt) && resetAt <= now ? 100 : b.remainingPct
  }
  return out
}

/** 3-tier classification of Claude remaining quota (unknown weekly -> `full`). */
export function classifyQuotaTier(
  { weeklyPct = null, fiveHourPct = null } = {},
  t = QUOTA_THRESHOLDS,
) {
  if (weeklyPct == null) return 'full'
  if (weeklyPct < t.priorityWeeklyPct) return 'r305_only'
  if (weeklyPct <= t.fullWeeklyPct) return 'priority_and_r305'
  if (fiveHourPct != null && fiveHourPct <= t.fullFiveHourPct) return 'priority_and_r305'
  return 'full'
}

/** Read + classify usage-quota.json -> { tier, weeklyPct, fiveHourPct, source, updatedAt }. Never throws. */
export function readUsageQuota({
  env = process.env,
  readFile = p => readFileSync(p, 'utf8'),
  now = Date.now(),
} = {}) {
  let doc
  try {
    doc = JSON.parse(readFile(usageQuotaPath(env)))
  } catch (err) {
    const source = err?.code === 'ENOENT' ? 'missing' : 'unreadable'
    return { tier: 'full', weeklyPct: null, fiveHourPct: null, source, updatedAt: null }
  }
  if (doc?.available === false)
    return {
      tier: 'full',
      weeklyPct: null,
      fiveHourPct: null,
      source: 'unavailable',
      updatedAt: null,
    }
  const windows = claudeQuotaWindows(doc, now)
  const updatedAt = typeof doc?.updatedAt === 'string' ? doc.updatedAt : null
  // Antigravity IDE (`agy-usage`) snapshots track the IDE's own quota, not first-party `claude` CLI sessions:
  // surface the % for status, but never gate CLI dispatch on them unless explicitly opted in.
  if (doc?.source === 'agy-usage' && env.KOVO_QUOTA_ENFORCE_AGY !== '1')
    return { tier: 'full', ...windows, source: 'agy-usage-non-cli', updatedAt }
  return {
    tier: classifyQuotaTier(windows),
    ...windows,
    source: windows.weeklyPct == null ? 'no_claude_window' : 'file',
    updatedAt,
  }
}

/** Default lane of a dispatch: read-only reviews ride lane 0; everything else is `standard`. */
export function defaultQuotaLane(mode) {
  return mode === 'review' ? 'r305-review' : 'standard'
}

/**
 * Quota admission for one job kind on one lane. Non-Claude kinds (Flash OpenRouter scans, gates, builds) are
 * never gated. -> { ok, gated, tier, lane, reason }.
 */
export function quotaAdmission({ jobKind, lane = 'standard', quota }) {
  const tier = quota?.tier ?? 'full'
  if (!Object.hasOwn(QUOTA_LANES, lane))
    return { ok: false, gated: true, tier, lane, reason: 'unknown_lane' }
  if (!JOB_PROFILES[jobKind]?.requiresClaude)
    return { ok: true, gated: false, tier, lane, reason: null }
  const ok = QUOTA_LANES[lane] <= TIER_MAX_LANE[tier]
  return { ok, gated: true, tier, lane, reason: ok ? null : `quota_${tier}` }
}
