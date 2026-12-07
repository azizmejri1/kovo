/**
 * docker-node-gc: idle per-node Docker garbage collection for the compute pool.
 *
 * When a probed node's free disk (`diskAvailGb`, scripts/lib/pool-disk-quota.mjs) drops below
 * `POOL_ADMISSION_LIMITS.gcBelowDiskGb` (45 GiB) and no Docker-kind placement lease is live on it, ONE POSIX sh
 * script (locally, or over the caller's BatchMode ssh executor) reclaims:
 *   - BuildKit builder cache older than `BUILDER_PRUNE_UNTIL`;
 *   - unused networks and volumes labelled `dev.kovo.lab=1` (orphans of torn-down lab witnesses / Flash scans).
 * Nothing else is touched: no images, no running containers, no unlabelled networks or volumes. Each prune's
 * exit status and the free disk after GC come back on one marker line; a failed prune never throws.
 *
 * Callers: `node scripts/pool-scheduler.mjs gc` and scripts/oss-fleet-split.mjs (before each worker lane).
 */

import { spawn } from 'node:child_process'
import {
  POOL_ADMISSION_LIMITS,
  REMOTE_DISK_PROBE_SH,
  parseRemoteDiskFields,
} from './pool-disk-quota.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'

export const LAB_LABEL = 'dev.kovo.lab=1'
export const BUILDER_PRUNE_UNTIL = '24h'
export const GC_MARKER = '__KOVO_DOCKER_GC__='
/** Wall-clock ceiling of one node's GC script (a cold builder-cache prune on a 2 TB disk takes minutes). */
export const GC_TIMEOUT_MS = 10 * 60_000

export const DOCKER_GC_SCRIPT = [
  'PATH="$HOME/.local/bin:$PATH"; export PATH',
  `command -v docker >/dev/null 2>&1 || { echo "${GC_MARKER}no_docker"; exit 0; }`,
  `b=0; docker builder prune -f --filter until=${BUILDER_PRUNE_UNTIL} >/dev/null 2>&1 || b=$?`,
  `n=0; docker network prune -f --filter label=${LAB_LABEL} >/dev/null 2>&1 || n=$?`,
  `v=0; docker volume prune -a -f --filter label=${LAB_LABEL} >/dev/null 2>&1 || v=$?`,
  REMOTE_DISK_PROBE_SH[0],
  `echo "${GC_MARKER}builder=$b network=$n volume=$v diskKb=$dk"`,
].join('; ')

/** Live Docker-kind placement leases per node name (a node with any is busy: never GC under a build). */
export function dockerLeasesByNode(leases = []) {
  const out = {}
  for (const l of leases) {
    if (l?.node && JOB_PROFILES[l.jobKind]?.requiresDocker) out[l.node] = (out[l.node] ?? 0) + 1
  }
  return out
}

/** Decide GC for one probed node -> { node, action: 'gc' | 'skip', reason, diskAvailGb }. */
export function planNodeGc(node, dockerLeases = 0, limits = POOL_ADMISSION_LIMITS) {
  const row = (action, reason) => ({
    node: node.name,
    action,
    reason,
    diskAvailGb: node.diskAvailGb ?? null,
  })
  if (!node.online) return row('skip', 'offline')
  if (!node.hasDocker) return row('skip', 'no_docker')
  if (!Number.isFinite(node.diskAvailGb)) return row('skip', 'disk_unknown')
  if (node.diskAvailGb >= limits.gcBelowDiskGb) return row('skip', 'disk_ok')
  if (dockerLeases > 0) return row('skip', 'busy')
  return row('gc', 'disk_below_gc_floor')
}

/** Parse the GC marker line -> { ok, builder, network, volume, diskAfterGb } (null when absent). */
export function parseGcOutput(stdout) {
  const line = String(stdout ?? '')
    .split('\n')
    .find(l => l.startsWith(GC_MARKER))
  if (!line) return null
  const body = line.slice(GC_MARKER.length).trim()
  if (body === 'no_docker') return { ok: false, reason: 'no_docker' }
  const kv = Object.fromEntries(body.split(/\s+/).map(p => p.split('=')))
  const rc = k => (/^\d+$/.test(kv[k] ?? '') ? Number(kv[k]) : null)
  const res = { builder: rc('builder'), network: rc('network'), volume: rc('volume') }
  const { diskAvailGb } = parseRemoteDiskFields([Number(kv.diskKb)])
  return {
    ok: res.builder === 0 && res.network === 0 && res.volume === 0,
    ...res,
    diskAfterGb: diskAvailGb,
  }
}

function runLocalScript(script, { timeoutMs = GC_TIMEOUT_MS } = {}) {
  return new Promise(done => {
    let stdout = ''
    let child
    try {
      child = spawn('bash', ['-c', script], { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      done({ code: null, stdout: '', error: err?.code ?? 'spawn_failed' })
      return
    }
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    timer.unref?.()
    child.stdout.on('data', c => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', err => done({ code: null, stdout, error: err?.code ?? 'spawn_failed' }))
    child.on('close', code => {
      clearTimeout(timer)
      done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` })
    })
  })
}

/**
 * GC every eligible node of a probed pool state in parallel.
 * deps: { exec(host, script, { sshTimeoutMs }) (remote; required for remote nodes), runLocal, dryRun, only }.
 * -> [{ node, action, reason, diskAvailGb, result? }] in pool order.
 */
export async function gcPool(state, leases = [], deps = {}) {
  const busy = dockerLeasesByNode(leases)
  const nodes = (Array.isArray(state) ? state : (state?.nodes ?? [])).filter(
    n => !deps.only || n.name === deps.only,
  )
  const runLocal = deps.runLocal ?? runLocalScript
  return Promise.all(
    nodes.map(async n => {
      const plan = planNodeGc(n, busy[n.name] ?? 0)
      if (plan.action !== 'gc' || deps.dryRun) return plan
      const res = n.local
        ? await runLocal(DOCKER_GC_SCRIPT, { timeoutMs: GC_TIMEOUT_MS })
        : await deps.exec(n.host ?? n.name, DOCKER_GC_SCRIPT, { sshTimeoutMs: GC_TIMEOUT_MS })
      const parsed = parseGcOutput(res.stdout)
      return { ...plan, result: parsed ?? { ok: false, reason: res.error ?? 'unparseable' } }
    }),
  )
}
