/**
 * pool-profiles: the compute pool's static cost model (extracted from scripts/pool-scheduler.mjs, which
 * re-exports every symbol here). Pure data + one lookup; zero dependencies.
 *
 *  - RESERVES: per node class headroom kept free for the desktop (interactive) or the OS (headless).
 *  - JOB_PROFILES: predicted per-job cost (`cores` sustained reservation, `burstCores` informational, `ramGb`)
 *    plus capability requirements. `requiresClaude` kinds are the ONLY kinds the usage-quota gate
 *    (scripts/lib/pool-disk-quota.mjs) can refuse; OpenRouter `flash-scan` jobs never need Claude quota.
 *    `requiresDocker` kinds pass the disk / container admission gate before placement. `headlessOnly` kinds
 *    (Docker labs, scans, builds, KVM certs) never land on an interactive node: the desktop gets 0 of them.
 *    Gates reserve 8 sustained cores (their measured steady state; `burstCores` 20 stays informational).
 *  - LEASE_TTL_MS: cross-process placement lease TTL per job kind (pool-leases.json; dead PIDs pruned sooner).
 *  - DEFAULT_POOL: `local` (interactive desktop) + the two headless 96-core workers.
 */

export const RESERVES = Object.freeze({
  interactive: Object.freeze({ coresRatio: 0.4, ramGb: 16 }),
  headless: Object.freeze({ coresRatio: 0.15, ramGb: 6 }),
})

const profile = (cores, burstCores, ramGb, caps = {}) =>
  Object.freeze({
    cores,
    burstCores,
    ramGb,
    requiresClaude: false,
    requiresDocker: false,
    requiresKvm: false,
    headlessOnly: false,
    ...caps,
  })

/** Predicted per-job cost. `cores` is the sustained reservation; `burstCores` is informational. */
export const JOB_PROFILES = Object.freeze({
  'coding-worker': profile(4, 8, 5, { requiresClaude: true }),
  'merge-gate': profile(8, 20, 10),
  'worker-gate': profile(8, 20, 10),
  tsc: profile(2, 4, 8),
  'docker-build': profile(6, 8, 8, { requiresDocker: true, headlessOnly: true }),
  'bench-scan': profile(6, 8, 10, { requiresDocker: true, headlessOnly: true }),
  'warm-farm': profile(4, 8, 12, { requiresDocker: true, headlessOnly: true }),
  'kvm-cert': profile(12, 16, 16, { requiresKvm: true, headlessOnly: true }),
  /** Standalone OpenRouter Flash per-repo warm-farm scan (docker lab + scanner); never Claude-quota gated. */
  'flash-scan': profile(6, 8, 10, { requiresDocker: true, headlessOnly: true }),
  /** Read-only Claude code audit of an external repo mirror (scripts/lib/oss-mirror-cache.mjs). */
  'code-audit': profile(1, 2, 3, { requiresClaude: true }),
  /** Docker lab witness (vulnerable app + clean twin) for ground-truth verification. */
  'lab-witness': profile(4, 6, 6, { requiresDocker: true, headlessOnly: true }),
  generic: profile(1, 2, 1),
})
export const DEFAULT_JOB_KIND = 'generic'

const MIN = 60_000
/** Cross-process placement lease TTL per job kind (a Flash scan runs 30m-45m; its lease outlives the scan). */
export const LEASE_TTL_MS = Object.freeze({
  'coding-worker': 15 * MIN,
  'merge-gate': 5 * MIN,
  'worker-gate': 5 * MIN,
  'docker-build': 20 * MIN,
  'flash-scan': 45 * MIN,
  'code-audit': 20 * MIN,
  'lab-witness': 30 * MIN,
})
export const DEFAULT_LEASE_TTL_MS = 10 * MIN
export function leaseTtlMs(jobKind) {
  return LEASE_TTL_MS[jobKind] ?? DEFAULT_LEASE_TTL_MS
}

export const DEFAULT_POOL = Object.freeze([
  Object.freeze({ name: 'local', local: true, interactive: true }),
  Object.freeze({ name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false }),
  Object.freeze({ name: 'kovo-worker-2', host: 'kovo-worker-2', local: false, interactive: false }),
])
