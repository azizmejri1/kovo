#!/usr/bin/env node
/**
 * pool-kvm-run: run a KVM VM certification on a HEADLESS pool node under a 45m renewable placement lease.
 *
 *   node scripts/pool-kvm-run.mjs release-smoke [--node auto|<headless-node>] [--wait-min 30] [--repo <dir>]
 *        [--dry-run] [--json] -- <scripts/release-smoke-vm.sh args...>
 *   node scripts/pool-kvm-run.mjs oss-dogfood   [same options] -- <foundry scripts/oss-dogfood-vm.sh args...>
 *
 * 1. headlessOnly: candidates are the compute pool's non-local, non-interactive nodes (pool-scheduler
 *    loadPoolConfig); `--node <name>` must be one of them (the interactive desktop is never a KVM target).
 * 2. Placement: probePool + scripts/lib/warm-farm-placement.mjs `acquireSlot` (`kvm-cert` job kind:
 *    /dev/kvm + load admission via selectNode, one VM gauntlet per node), polling up to `--wait-min`.
 * 3. The lease (45m TTL) is renewed every 15m while the VM runs and released on every exit path.
 * 4. The job runs through pool-scheduler `runRemoteJob` (secret-free bundle of the local HEAD, isolated
 *    remote worktree, SIGTERM rescue): `bash scripts/release-smoke-vm.sh <args>` or
 *    `bash <remote foundry>/scripts/oss-dogfood-vm.sh --kovo-repo "$PWD" <args>` (remote foundry:
 *    `$KOVO_REMOTE_FOUNDRY_DIR`, else `~/foundry`).
 * Exit: the remote script's exit code; 2 usage; 3 no headless node opened within --wait-min; 75 unreachable.
 */
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  PoolConfigError,
  USAGE_EXIT_CODE,
  WAIT_EXIT_CODE,
  loadPoolConfig,
  probePool,
  remotePathExpr,
  runRemoteJob,
  shellQuote,
} from './pool-scheduler.mjs'
import {
  KVM_JOB_KIND,
  KVM_LEASE_TTL_MS,
  KVM_SLOTS_PER_NODE,
  PLACEMENT_POLL_MS,
  acquireSlot,
  startLeaseRenewal,
} from './lib/warm-farm-placement.mjs'

export const SCHEMA = 'kovo.pool-kvm-run/v1'
export const DEFAULT_WAIT_MIN = 30
export const MAX_WAIT_MIN = 240
export const DEFAULT_REMOTE_FOUNDRY_DIR = '~/foundry'
export const KINDS = Object.freeze({
  'release-smoke': { script: 'scripts/release-smoke-vm.sh', foundry: false },
  'oss-dogfood': { script: 'scripts/oss-dogfood-vm.sh', foundry: true },
})
export const USAGE =
  'usage: node scripts/pool-kvm-run.mjs <release-smoke|oss-dogfood> [--node auto|<headless-node>]' +
  ' [--wait-min 30] [--repo <dir>] [--dry-run] [--json] -- <script args...>\n'

export class KvmUsageError extends Error {}

export function parseArgs(argv) {
  const sep = argv.indexOf('--')
  const head = sep === -1 ? argv : argv.slice(0, sep)
  const scriptArgs = sep === -1 ? [] : argv.slice(sep + 1)
  const [kind, ...rest] = head
  if (kind === '-h' || kind === '--help') return { help: true }
  if (!Object.hasOwn(KINDS, kind ?? ''))
    throw new KvmUsageError('first argument must be release-smoke | oss-dogfood')
  const o = {
    kind,
    node: 'auto',
    waitMin: DEFAULT_WAIT_MIN,
    repo: process.cwd(),
    dryRun: false,
    json: false,
    scriptArgs,
  }
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]
    if (a === '--dry-run' || a === '--json') {
      o[a === '--dry-run' ? 'dryRun' : 'json'] = true
      continue
    }
    const v = rest[++i]
    if (v === undefined) throw new KvmUsageError(`${a} requires a value`)
    if (a === '--node') o.node = v
    else if (a === '--repo') o.repo = resolve(v)
    else if (a === '--wait-min') {
      o.waitMin = Number(v)
      if (!Number.isInteger(o.waitMin) || o.waitMin < 0 || o.waitMin > MAX_WAIT_MIN)
        throw new KvmUsageError(`--wait-min must be an integer in [0, ${MAX_WAIT_MIN}]`)
    } else throw new KvmUsageError(`unknown argument ${JSON.stringify(a)}`)
  }
  return o
}

/** headlessOnly: non-local, non-interactive pool nodes; an explicit `--node` must be one of them. */
export function headlessCandidates(pool, node = 'auto') {
  const headless = pool.filter(n => !n.local && !n.interactive)
  if (headless.length === 0) throw new KvmUsageError('the compute pool has no headless node')
  if (node === 'auto') return headless
  const pick = headless.filter(n => n.name === node)
  if (pick.length === 0) throw new KvmUsageError(`--node ${node} is not a headless pool node`)
  return pick
}

/** Remote command (runs inside the isolated remote worktree; every user arg is single-quoted). */
export function buildKvmCommand(kind, scriptArgs, env = process.env) {
  const k = KINDS[kind]
  const args = scriptArgs.map(shellQuote).join(' ')
  if (!k.foundry) return `bash ${k.script}${args ? ` ${args}` : ''}`
  const foundry = remotePathExpr(env.KOVO_REMOTE_FOUNDRY_DIR || DEFAULT_REMOTE_FOUNDRY_DIR)
  return `bash ${foundry}/${k.script} --kovo-repo "$PWD"${args ? ` ${args}` : ''}`
}

export function planKvmRun(opts, deps = {}) {
  const env = deps.env ?? process.env
  const pool = (deps.loadPool ?? loadPoolConfig)({ env })
  const candidates = headlessCandidates(pool, opts.node)
  return {
    schema: SCHEMA,
    kind: opts.kind,
    jobKind: KVM_JOB_KIND,
    candidates: candidates.map(n => n.name),
    leaseTtlMs: KVM_LEASE_TTL_MS,
    renewEveryMs: Math.floor(KVM_LEASE_TTL_MS / 3),
    waitMs: opts.waitMin * 60_000,
    cmd: buildKvmCommand(opts.kind, opts.scriptArgs, env),
    nodes: candidates,
  }
}

const publicPlan = ({ nodes, ...plan }) => plan

/** Place, renew, run, release. Returns `{ exitCode, report }`; never leaves a lease behind. */
export async function runKvm(opts, deps = {}) {
  const plan = planKvmRun(opts, deps)
  if (opts.dryRun) return { exitCode: 0, report: { ...publicPlan(plan), dryRun: true } }
  const probe = () => (deps.probe ?? probePool)({ nodes: plan.nodes })
  const slot = await (deps.acquire ?? acquireSlot)({
    probe,
    nodes: plan.candidates,
    jobKind: KVM_JOB_KIND,
    perNodeCap: KVM_SLOTS_PER_NODE,
    ttlMs: KVM_LEASE_TTL_MS,
    waitMs: plan.waitMs,
    pollMs: deps.pollMs ?? PLACEMENT_POLL_MS,
    leaseOpts: deps.leaseOpts ?? {},
  })
  const report = { ...publicPlan(plan), dryRun: false }
  if (!slot.node)
    return { exitCode: WAIT_EXIT_CODE, report: { ...report, placed: false, reason: slot.reason } }
  const renewal = (deps.startRenewal ?? startLeaseRenewal)(slot, {
    leaseOpts: deps.leaseOpts ?? {},
  })
  try {
    const res = await (deps.runRemote ?? runRemoteJob)({
      host: slot.host,
      nodeName: slot.node,
      cmd: plan.cmd,
      repoDir: opts.repo,
      jobName: `kvm-${opts.kind}`,
      jobKind: KVM_JOB_KIND,
      stdout: opts.json ? process.stderr : process.stdout, // --json keeps stdout to the one report line
      deps: { signalTarget: process },
    })
    const exitCode = Number.isInteger(res?.exitCode) ? res.exitCode : 1
    return {
      exitCode,
      report: { ...report, placed: true, node: slot.node, exitCode, reason: res?.reason ?? null },
    }
  } finally {
    renewal.stop()
  }
}

async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
    if (opts.help) return void process.stdout.write(USAGE)
    const { exitCode, report } = await runKvm(opts)
    process.stdout.write(opts.json || opts.dryRun ? `${JSON.stringify(report)}\n` : '')
    if (!opts.json && !opts.dryRun)
      process.stderr.write(
        `pool-kvm-run: ${report.placed ? `node=${report.node}` : `unplaced reason=${report.reason}`} exit=${exitCode}\n`,
      )
    process.exitCode = exitCode
  } catch (err) {
    if (!(err instanceof KvmUsageError || err instanceof PoolConfigError)) throw err
    process.stderr.write(`pool-kvm-run: ${err.message}\n${USAGE}`)
    process.exitCode = USAGE_EXIT_CODE
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(err => {
    process.stderr.write(`pool-kvm-run: fatal: ${String(err?.message ?? err).slice(0, 200)}\n`)
    process.exitCode = 1
  })
}
