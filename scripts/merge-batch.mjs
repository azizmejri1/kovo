#!/usr/bin/env node
/**
 * Speculative batch merge train (Bors / GitHub-Merge-Queue style).
 *
 * N ready branches -> ONE combined ephemeral merge tip -> ONE gate. PASS fast-forwards <base> in a
 * single CAS ref update. FAIL runs a parallel O(log N) binary bisect (the two halves on the top-2
 * distinct eligible pool nodes, headless workers ahead of `local`; legacy left=remote/right=local when
 * < 1 remote is eligible) so innocent branches still land and the guilty branch(es) are isolated.
 *
 * Invariants (shared with scripts/merge-stream.sh):
 *   - `main-red.lock` blocks everything unless --clear-red-lock (lock removed only after a PASS landing);
 *   - every branch clears the independent kernel review lane (R3-05) or is partitioned out as
 *     BLOCKED_KERNEL_REVIEW — it never poisons the rest of the batch;
 *   - every non-test/non-doc tip also runs the 8-Rule Opus seam gate (scripts/opus-diff-review.mjs)
 *     IN PARALLEL with the gate (~0s added wall-clock); un-overridden P0 findings eject only the blamed
 *     branch(es) as BLOCKED_OPUS_REVIEW and the clean rest re-runs; timeouts degrade to DEGRADED_ASYNC.
 *     A branch whose `refs/notes/premerge-opus-review` PASS note is bound to its exact tree SHA AND the
 *     exact base SHA skips only that redundant seam review (any mismatch -> full review, fail-closed);
 *   - `--from-queue` claims every ready ticket of scripts/lib/merge-train-queue.mjs (pinned to the
 *     claimed SHAs) and settles each claim from this run's verdicts (the rolling single-consumer train);
 *   - every landed SHA is exactly the gated SHA (stamped with a `refs/notes/merge-gate` PASS note so
 *     .githooks/reference-transaction accepts it). When <base> moved (our own earlier landing or an
 *     external push) the group is re-merged on the new base and re-gated before it lands.
 *
 * Usage: node scripts/merge-batch.mjs <branch1> [branch2 ...] | --from-queue [--base main]
 *          [--remote-gate auto|force|off] [--clear-red-lock] [--push] [--sync-warm-farm] [--dry-run] [--no-opus-review] [--json]
 * Env:   KOVO_NO_OPUS_REVIEW=1        same as --no-opus-review
 *        KOVO_MERGE_AUTO_PUSH=1       same as --push
 *        KOVO_MERGE_AUTO_SYNC_FARM=1  same as --sync-warm-farm
 *        KOVO_SYNC_WARM_FARM_BIN      override the --sync-warm-farm script (default scripts/sync-warm-farm.sh)
 *        KOVO_REVIEW_QUEUE_FILE       Opus review audit queue (default <state dir>/review-queue.json)
 *        KOVO_MERGE_BATCH_GATE_CMD   custom gate command (runs locally in the tip worktree)
 *        KOVO_MERGE_BATCH_REMOTE_HOST explicit remote-gate host override (bisect left halves / --remote-gate force);
 *                                     default: a leased pool-scheduler pick of the best headless node, else local
 *        KOVO_MERGE_GATE_PLACE_WAIT_SEC / _POLL_SEC  bounded re-pick on transient capacity waits (default 120 / 15)
 *        KOVO_MERGE_GATE_LEASE_RENEW_SEC  merge-gate lease heartbeat while a remote gate runs (default 60)
 *                                     (scripts/lib/merge-gate-placement.mjs; tunables, not feature flags)
 *        KOVO_GATE_STATE_DIR          dir holding main-red.lock + merge-logs (default ~/.config/kovo)
 *        KOVO_GATE_CACHE_BYPASS=1     ignore the tree-SHA refs/notes/gate-cache PASS cache (forced fresh gate run)
 * Exit:  0 all candidates landed (or already in base), 1 anything left behind, 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync, mkdirSync, mkdtempSync, openSync, closeSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, unlinkSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_TIMEOUT_SEC as OPUS_TIMEOUT_SEC, appendQueue, changedProdFiles } from './opus-diff-review.mjs'
import { BUILD_SHA_STAMP, UI_BUILD_INPUT_RE_SRC } from './sync-remote-main.mjs'
import { loadPoolConfig, probePool, selectNode } from './pool-scheduler.mjs'
import { applyBatchResults, dequeueReadyBatch, describeRedLock, releaseClaims, verifyPremergeReview } from './lib/merge-train-queue.mjs'
import { attributeFindings, planOpusEjection } from './lib/merge-batch-blame.mjs'
import { gateCacheKey, lookupGateCache, recordGatePass } from './lib/gate-tree-cache.mjs'
import { parsePickDecision, pickWithBoundedWait, startLeaseHeartbeat } from './lib/merge-gate-placement.mjs'

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
export const REMOTE_UNREACHABLE = 75
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const FALLBACK_ID = { GIT_AUTHOR_NAME: 'kovo-merge-batch', GIT_AUTHOR_EMAIL: 'merge-batch@kovo.local', GIT_COMMITTER_NAME: 'kovo-merge-batch', GIT_COMMITTER_EMAIL: 'merge-batch@kovo.local' }

export const USAGE = `Usage: node scripts/merge-batch.mjs <branch1> [branch2 ...] | --from-queue [--base main]
         [--remote-gate auto|force|off] [--clear-red-lock] [--push] [--sync-warm-farm] [--dry-run]
         [--no-opus-review] [--json]

Speculative batch merge train: combines N disjoint ready branches into ONE ephemeral merge tip,
runs ONE gate, fast-forwards <base> on PASS, and on FAIL bisects both halves in parallel
(top-2 pool nodes, e.g. kovo-worker-1 + kovo-worker-2; local only when < 2 remotes are eligible)
until the guilty branch(es) are isolated.

  --base <ref>          branch to fast-forward (default: main)
  --from-queue          claim every ready ticket of the rolling merge-train queue (scripts/lib/merge-train-queue.mjs)
  --remote-gate <mode>  auto (pool node, local fallback) | force (remote only) | off (local only)
  --clear-red-lock      allow running while main-red.lock exists; removed after a PASS landing
  --push                git push origin <base> after a PASS landing (also KOVO_MERGE_AUTO_PUSH=1;
                        a failed push only warns — the local landing stands)
  --sync-warm-farm      bash scripts/sync-warm-farm.sh --ref <base> after a PASS landing (also
                        KOVO_MERGE_AUTO_SYNC_FARM=1; offline host / sync failure only warns)
  --dry-run             gate + bisect, but never stamp notes or move <base>
  --no-opus-review      skip the parallel 8-Rule Opus seam gate (also KOVO_NO_OPUS_REVIEW=1)
  --json                machine-readable result on stdout

Statuses: MERGED WOULD_MERGE NOOP MISSING BLOCKED_RED_MAIN BLOCKED_KERNEL_REVIEW BLOCKED_OPUS_REVIEW
          CONFLICT_DEFERRED GATE_FAILED GATE_UNAVAILABLE BASE_MOVED FF_FAILED
`

function git(cwd, args, { env, allowFail = false } = {}) {
  const childEnv = ensureKovoTmpEnv(env ? { ...process.env, ...env } : process.env)
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: childEnv, maxBuffer: 64 << 20 })
  if (r.status !== 0 && !allowFail) throw new Error(`git ${args.join(' ')} failed (${r.status}): ${(r.stderr || '').trim().split('\n').slice(-3).join(' | ')}`)
  return { ok: r.status === 0, status: r.status, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() }
}
const revParse = (repo, ref) => { const r = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { allowFail: true }); return r.ok ? r.out : '' }
const isAncestor = (repo, a, b) => git(repo, ['merge-base', '--is-ancestor', a, b], { allowFail: true }).ok
const short = (sha) => (sha ? sha.slice(0, 8) : '-')
const slug = (s) => s.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)

function identityEnv(repo) {
  const hasName = !!(process.env.GIT_COMMITTER_NAME || git(repo, ['config', '--get', 'user.name'], { allowFail: true }).out)
  const hasEmail = !!(process.env.GIT_COMMITTER_EMAIL || git(repo, ['config', '--get', 'user.email'], { allowFail: true }).out)
  return hasName && hasEmail ? {} : FALLBACK_ID
}

/** Ephemeral merge tip of `branches` on `baseSha` without touching any worktree (merge-tree + commit-tree). */
export function buildTip(repo, baseSha, branches, idEnv = identityEnv(repo)) {
  let head = baseSha
  const included = []
  const conflicts = []
  for (const b of branches) {
    if (isAncestor(repo, b.sha, head)) { included.push(b); continue }
    if (isAncestor(repo, head, b.sha)) { head = b.sha; included.push(b); continue }
    const mt = git(repo, ['merge-tree', '--write-tree', '--no-messages', head, b.sha], { allowFail: true })
    if (!mt.ok) { conflicts.push(b); continue }
    const tree = mt.out.split('\n')[0]
    head = git(repo, ['commit-tree', tree, '-p', head, '-p', b.sha, '-m', `Merge ${b.name} (merge batch)`], { env: idEnv }).out
    included.push(b)
  }
  return { tip: head, included, conflicts }
}

function defaultKernelReview({ worktree, base }) {
  const script = join(SCRIPT_DIR, 'check-kernel-review.ts')
  if (!existsSync(script)) return { ok: true, note: 'kernel review script absent' }
  // Trusted copy from this checkout (never the candidate branch's own copy) over pre-merge..merge.
  const argv = [script, '--root', worktree, '--base', base]
  const r = spawnSync(process.execPath, argv, { env: ensureKovoTmpEnv(), encoding: 'utf8', maxBuffer: 16 << 20 })
  const tail = `${r.stdout || ''}\n${r.stderr || ''}`.trim().split('\n').filter(Boolean).slice(-1)[0] || ''
  return { ok: r.status === 0, note: r.status === 0 ? '' : `kernel review rc=${r.status}: ${tail.slice(0, 160)}` }
}

function linkInto(repo, wt, rel) {
  const src = join(repo, rel)
  if (existsSync(src) && existsSync(dirname(join(wt, rel))) && !existsSync(join(wt, rel))) {
    try { symlinkSync(realpathSync(src), join(wt, rel)) } catch { /* best-effort warm deps */ }
  }
}

function runLogged(cmd, args, { cwd, env, logPath }) {
  return new Promise((resolveP) => {
    const fd = openSync(logPath, 'a')
    const child = spawn(cmd, args, { cwd, env: ensureKovoTmpEnv({ ...process.env, ...env }), stdio: ['ignore', fd, fd] })
    child.on('error', () => { closeSync(fd); resolveP(127) })
    child.on('close', (code) => { closeSync(fd); resolveP(code ?? 1) })
  })
}

const UI_BUILD_INPUT_RE = new RegExp(UI_BUILD_INPUT_RE_SRC)

/**
 * BH16-03: may the main checkout's build/ be shared with a gate worktree for base..tip? Only when its
 * `.kovo-build-sha` stamp is exactly `baseSha` AND base..tip touches no UI/SSR build input (mirrors
 * merge-stream.sh prepare_build + pool-scheduler remote-gate). Otherwise worker-gate.sh prebuilds fresh.
 */
export function buildReusable(repo, baseSha, tipSha) {
  if (!existsSync(join(repo, 'build'))) return { ok: false, reason: 'no build/' }
  let stamp = ''
  try { stamp = readFileSync(join(repo, BUILD_SHA_STAMP), 'utf8').split('\n')[0].trim() } catch { /* unstamped */ }
  if (!/^[0-9a-f]{40}$/.test(stamp)) return { ok: false, reason: `${BUILD_SHA_STAMP} missing` }
  if (stamp !== baseSha) return { ok: false, reason: `${BUILD_SHA_STAMP} ${short(stamp)} != base ${short(baseSha)}` }
  const diff = git(repo, ['diff', '--name-only', '--no-renames', baseSha, tipSha], { allowFail: true })
  if (!diff.ok) return { ok: false, reason: 'base..tip diff failed' }
  const hit = diff.out.split('\n').find((f) => f && UI_BUILD_INPUT_RE.test(f))
  return hit ? { ok: false, reason: `UI/SSR build input changed (${hit})` } : { ok: true, reason: '' }
}

/**
 * Pick a merge-gate pool node: a parsePickDecision() decision `{ action, host, leaseId, reason, bestNode, ... }`.
 * `node` pins the pick to one pool node, `excludeNode` skips one (name or ssh host). `host` is '' unless a remote
 * node was placed; `leaseId` is the placement lease pool-scheduler recorded (the caller MUST releasePoolLease it).
 * A missing scheduler is a non-transient wait.
 */
export function pickPoolHost(repo, run = spawnSync, { node = '', excludeNode = '' } = {}) {
  const sched = join(SCRIPT_DIR, 'pool-scheduler.mjs')
  if (!existsSync(sched)) return { ...parsePickDecision('{}'), reason: 'pool_scheduler_missing' }
  const pin = [...(node ? ['--node-name', node] : []), ...(excludeNode ? ['--exclude-node', excludeNode] : [])]
  const argv = [sched, 'pick', '--job', 'merge-gate', '--json', ...pin]
  const r = run(process.execPath, argv, { cwd: repo, env: ensureKovoTmpEnv(), encoding: 'utf8', timeout: 20_000 })
  return parsePickDecision(r?.stdout)
}

/** Release a pool-scheduler placement lease (best-effort: a failed release only warns; leases also expire). */
export function releasePoolLease(repo, leaseId, run = spawnSync) {
  if (!leaseId) return
  const argv = [join(SCRIPT_DIR, 'pool-scheduler.mjs'), 'release', '--lease-id', leaseId, '--json']
  const r = run(process.execPath, argv, { cwd: repo, env: ensureKovoTmpEnv(), encoding: 'utf8', timeout: 20_000 })
  if (r?.status !== 0) process.stderr.write(`merge-batch: warning: pool lease ${leaseId} release exited ${r?.status}\n`)
}

/**
 * Pure bisect placement over probePool() state: the top-2 distinct eligible nodes for a merge gate,
 * headless remote workers first (by headroom, then pool order); `local` fills the second slot only when
 * < 2 remotes are eligible. null when no remote is eligible (the gate's own remote/local placement applies).
 */
export function pickBisectNodes(poolState, { jobKind = 'merge-gate' } = {}) {
  const nodes = Array.isArray(poolState) ? poolState : poolState?.nodes ?? []
  const remotes = nodes
    .map((node, order) => ({ node, order, d: node.local ? null : selectNode([node], jobKind) }))
    .filter((x) => x.d?.action === 'place')
    .sort((a, b) => b.d.effectiveFreeRatio - a.d.effectiveFreeRatio || a.order - b.order)
    .map((x) => x.node.name)
  if (!remotes.length) return null
  return remotes.length >= 2 ? remotes.slice(0, 2) : [remotes[0], 'local']
}

/** Pure: map picked pool node names to SSH host aliases (`local` stays `local`; unknown names pass through). */
export function resolveBisectHosts(picked, nodes) {
  if (!picked) return null
  const byName = new Map((nodes ?? []).map((n) => [n.name, n]))
  return picked.map((name) => (name === 'local' ? 'local' : byName.get(name)?.host ?? name))
}

/**
 * Bisect placement: probe the pool once per bisect round and pin the two halves to the top-2 nodes.
 * null (no eligible remote, or a config/probe error) leaves both halves on the gate's own remote/local
 * placement; an error is reported on stderr so it is never confused with "no eligible node".
 */
export async function defaultBisectHosts() {
  try {
    const nodes = loadPoolConfig()
    return resolveBisectHosts(pickBisectNodes(await probePool({ nodes })), nodes)
  } catch (err) {
    const kind = err?.name || 'Error'
    const msg = String(err?.message ?? err).split('\n')[0].slice(0, 200)
    process.stderr.write(`merge-batch: bisect placement failed (${kind}: ${msg}); using the gate's remote/local placement\n`)
    return null
  }
}

/**
 * Default gate: remote via pool-scheduler remote-gate (exit 75 => unreachable: one sibling headless node via
 * `pick --exclude-node`, then the local worktree gate), else local worktree gate.
 * A PASS already recorded in refs/notes/gate-cache for the identical tip tree + base tree + gate fingerprint
 * skips the run (scripts/lib/gate-tree-cache.mjs); every fresh PASS is recorded there (never on --dry-run).
 * Every placement is a leased pool-scheduler pick (bounded re-pick on transient capacity waits): bisect pins and
 * `local` halves pick on their pinned node (`--node-name`; an unplaceable remote pin re-picks unpinned); leases
 * are renewed every 60s while a remote gate runs and always released (scripts/lib/merge-gate-placement.mjs).
 * KOVO_MERGE_BATCH_REMOTE_HOST is only an explicit override for `remote`-hinted halves / --remote-gate force.
 * io (tests): { spawnSync, runLogged } replace the pool-scheduler pick/release and gate process runners;
 * { sleep, now, renewLease } replace the placement-wait clock and the in-process lease renewal.
 */
export function makeDefaultGate(opts, io = {}) {
  const runSync = io.spawnSync || spawnSync
  const runGate = io.runLogged || runLogged
  const customCmd = process.env.KOVO_MERGE_BATCH_GATE_CMD || ''
  const gateCmd = customCmd || DEFAULT_GATE_CMD
  const remoteHost = process.env.KOVO_MERGE_BATCH_REMOTE_HOST || '' // explicit override only
  const say = (m) => process.stderr.write(`${m}\n`)
  const logDir = join(opts.stateDir, 'merge-logs')
  async function local({ baseSha, tipSha, logPath }) {
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-gate-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(opts.repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
      for (const rel of ['node_modules', 'worker/node_modules']) linkInto(opts.repo, wt, rel)
      const reuse = buildReusable(opts.repo, baseSha, tipSha)
      if (reuse.ok) linkInto(opts.repo, wt, 'build')
      else if (existsSync(join(opts.repo, 'build'))) {
        process.stderr.write(`merge-batch: not sharing build/ with the gate worktree (${reuse.reason}); gate prebuilds fresh\n`)
      }
      const env = {
        KOVO_CONTRACT_BASE: baseSha, KOVO_GATE_BASE_REF: baseSha, KOVO_MERGE_STREAM_BASE: opts.base, KOVO_MERGE_BATCH_TIP: tipSha,
      }
      const rc = await runGate('bash', ['-c', gateCmd], { cwd: wt, logPath, env })
      return { ok: rc === 0, host: 'local', rc }
    } finally {
      git(opts.repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
  }
  const idEnv = identityEnv(opts.repo)
  return async function gate(req) {
    const key = gateCacheKey(git, opts.repo, { baseSha: req.baseSha, tipSha: req.tipSha, gateCmd })
    const cached = lookupGateCache(git, opts.repo, key)
    if (cached.hit) {
      process.stderr.write(`merge-batch: gate-cache hit (tree ${short(key.tree)}, base tree ${short(key.baseTree)}); skipping ${gateCmd}\n`)
      return { ok: true, host: 'cache', cached: true, rc: 0, logPath: '' }
    }
    const r = await placedGate(req)
    if (r.ok && !opts.dryRun) recordGatePass(git, opts.repo, key, { host: r.host, env: idEnv })
    return r
  }
  async function placedGate({ baseSha, tipSha, label, hint, host: pinned }) {
    mkdirSync(logDir, { recursive: true })
    const logPath = join(logDir, `${slug(label)}-${Date.now()}.log`)
    const mode = customCmd ? 'off' : opts.remoteGate
    const leases = new Set()
    // One leased merge-gate pick (`pin`: { node, excludeNode }); `once` skips the bounded transient re-pick.
    const place = async (pin, once = false) => {
      const pickOnce = () => pickPoolHost(opts.repo, runSync, pin)
      const pick = once ? pickOnce() : await pickWithBoundedWait(pickOnce, { sleep: io.sleep, now: io.now, tag: 'merge-batch' })
      if (pick.leaseId) leases.add(pick.leaseId)
      return pick
    }
    const drop = (id) => { if (leases.delete(id)) releasePoolLease(opts.repo, id, runSync) }
    let host = ''
    let pick = null
    // Bisect pins and `local` halves are leased picks on that node; a remote pin that cannot place re-picks unpinned.
    const target = mode === 'force' ? (pinned && pinned !== 'local' ? pinned : '') : pinned || (hint === 'local' ? 'local' : '')
    if (mode === 'off') host = ''
    else if (!target && remoteHost && (hint === 'remote' || mode === 'force')) host = remoteHost
    else {
      if (target) pick = await place({ node: target }, target !== 'local')
      if (target !== 'local' && pick?.action !== 'place') pick = await place({})
      host = pick.host
      const why = pick.action === 'place' ? `placed ${pick.node || 'local'}` : pick.reason || 'wait'
      const then = mode === 'force' ? 'remote gate unavailable (--remote-gate force)' : 'gate runs locally'
      if (!host && target !== 'local') say(`merge-batch: no headless pool node placeable for ${label} (${why}); ${then}`)
    }
    // The placement leases cover the whole gate (remote, sibling retry, or local fallback) and are always released.
    try {
      if (!host && mode === 'force') return { ok: false, unavailable: true, host: 'no-headless-node', rc: REMOTE_UNREACHABLE, logPath }
      for (let attempt = 0; host && attempt < 2; attempt++) {
        const r = await remote(host, pick?.leaseId, { baseSha, tipSha, label, logPath })
        if (r.rc !== REMOTE_UNREACHABLE) return { ok: r.rc === 0, host, rc: r.rc, logPath }
        if (mode === 'force' && (attempt === 1 || remoteHost)) return { ok: false, unavailable: true, host, rc: r.rc, logPath }
        // Exit 75 (unreachable): one sibling headless node before the local fallback; the dead node's lease goes now.
        if (pick?.leaseId) drop(pick.leaseId)
        const failed = host
        pick = attempt === 0 && !remoteHost ? await place({ excludeNode: failed }, true) : null
        host = pick?.action === 'place' && pick.host !== failed ? pick.host : ''
        if (host) say(`merge-batch: remote gate on ${failed} unreachable; retrying ${label} on sibling ${host}`)
        else if (mode === 'force') return { ok: false, unavailable: true, host: failed, rc: r.rc, logPath }
      }
      return { ...(await local({ baseSha, tipSha, logPath })), logPath }
    } finally {
      for (const id of [...leases]) drop(id)
    }
  }
  /** Run the default gate on `host` via pool-scheduler remote-gate, renewing `leaseId` while it runs; resolves { rc }. */
  async function remote(host, leaseId, { baseSha, tipSha, label, logPath }) {
    const args = [join(SCRIPT_DIR, 'pool-scheduler.mjs'), 'remote-gate', '--host', host, '--repo', opts.repo, '--sha', tipSha,
      '--base-sha', baseSha, '--base-ref', opts.base, '--gate-cmd', gateCmd]
    if (LABEL_RE.test(label)) args.push('--branch', label)
    // runLogged is an async child, so the in-process heartbeat timer fires while the remote gate runs.
    const stopHeartbeat = startLeaseHeartbeat(leaseId ?? '', { renew: io.renewLease, tag: 'merge-batch', log: say })
    try { return { rc: await runGate(process.execPath, args, { cwd: opts.repo, logPath, env: {} }) } } finally { stopHeartbeat() }
  }
}

/**
 * Default Opus seam review of base..tip: in-process fast-skip for test/doc-only tips, else the trusted
 * scripts/opus-diff-review.mjs (this checkout's copy) in a detached tip worktree. Never deadlocks: a crash,
 * unparsable output, or a hung child (script timeout + grace) degrades to DEGRADED_ASYNC and is queued.
 */
async function defaultOpusReview({ repo, baseSha, tipSha, queueFile }) {
  if (!changedProdFiles(repo, baseSha, tipSha).length) return { verdict: 'PASS', skipped: true, reason: 'no_prod_files', findings: [] }
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-opus-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    git(repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
    const args = [join(SCRIPT_DIR, 'opus-diff-review.mjs'), '--base', baseSha, '--head', 'HEAD', '--cwd', wt, '--queue-file', queueFile, '--json']
    const r = await new Promise((done) => {
      let out = ''
      const child = spawn(process.execPath, args, { cwd: wt, env: ensureKovoTmpEnv(), stdio: ['ignore', 'pipe', 'inherit'] })
      const guard = setTimeout(() => { child.kill('SIGKILL'); done({ code: null, out: '', reason: 'review process exceeded its timeout grace' }) }, (OPUS_TIMEOUT_SEC + 30) * 1000)
      child.stdout.on('data', (c) => { out += c })
      child.on('error', (err) => { clearTimeout(guard); done({ code: null, out: '', reason: `spawn-error: ${err.code || err.message}` }) })
      child.on('close', (code) => { clearTimeout(guard); done({ code, out }) })
    })
    let parsed = null
    try { parsed = JSON.parse(r.out.trim().split('\n').pop() || '') } catch (err) { r.reason ||= `unparsable review output (exit ${r.code}): ${err.message}` }
    if (parsed && ['PASS', 'BLOCK', 'DEGRADED_ASYNC'].includes(parsed.verdict)) return parsed
    const reason = r.reason || `review exited ${r.code} without a verdict`
    appendQueue(queueFile, [{ type: 'DEGRADED_ASYNC', base: baseSha, head: tipSha, reason, ts: new Date().toISOString() }])
    return { verdict: 'DEGRADED_ASYNC', reason, findings: [] }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
    rmSync(wt, { recursive: true, force: true })
  }
}

/**
 * Map blocking findings on the merged `tipSha` to the batch branch(es) that introduced / modified the flagged
 * lines (git blame + commit reachability, then hunk line-range overlap; scripts/lib/merge-batch-blame.mjs).
 * Returns { byBranch: name -> findings[], unattributed: findings[] }.
 */
export function blameBranches(repo, baseSha, tipSha, group, blocking) {
  return attributeFindings(git, repo, { baseSha, tipSha, group, findings: blocking })
}

const REF_UPDATE_SH = `set -u
base_ref="$1"; old="$2"; new="$3"; label="$4"; red_lock="\${5:-}"; waived_ino="\${6:-}"; waived_body="\${7:-}"
if [ -n "$red_lock" ] && [ -e "$red_lock" ]; then
  ino="$(ls -di -- "$red_lock" 2>/dev/null | awk '{print $1}')"
  if [ -z "$waived_ino" ] || [ "$ino" != "$waived_ino" ] || ! printf '%s' "$waived_body" | cmp -s - "$red_lock"; then
    echo "BLOCKED_RED_MAIN $red_lock"; exit 5
  fi
fi
cur="$(git rev-parse --verify --quiet "refs/heads/$base_ref^{commit}")" || { echo "FF_FAILED base ref missing"; exit 4; }
[ "$cur" = "$old" ] || { echo "BASE_MOVED $cur"; exit 3; }
wt=""; path=""
while IFS= read -r line; do
  case "$line" in "worktree "*) path="\${line#worktree }";; "branch refs/heads/$base_ref") wt="$path"; break;; esac
done <<EOF
$(git worktree list --porcelain)
EOF
if [ -n "$wt" ]; then git -C "$wt" merge --ff-only --quiet "$new" >/dev/null 2>&1 || { echo "FF_FAILED merge --ff-only in $wt"; exit 4; }
else git update-ref -m "merge-batch: Fast-forward $label" "refs/heads/$base_ref" "$new" "$old" || { echo "FF_FAILED update-ref refused"; exit 4; }; fi
echo OK`

/**
 * CAS fast-forward of refs/heads/<base> under a short repo-wide flock (.git/kovo-ref-update.lock).
 * `redLockFile` (optional): refuse with BLOCKED_RED_MAIN when it exists, checked under that same flock —
 * unless it still is exactly the `waived` snapshot (same inode + content) that --clear-red-lock observed at preflight.
 */
export function fastForward(repo, base, oldSha, newSha, label, redLockFile = '', waived = null) {
  const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir']).out
  const lock = join(common, 'kovo-ref-update.lock')
  const shArgs = ['-c', REF_UPDATE_SH, 'merge-batch-ff', base, oldSha, newSha, label, redLockFile,
    waived?.ino || '', waived?.content ?? '']
  const hasFlock = spawnSync('flock', ['--version'], { encoding: 'utf8' }).status === 0
  const r = hasFlock
    ? spawnSync('flock', ['-w', '10', lock, 'bash', ...shArgs], { cwd: repo, encoding: 'utf8' })
    : spawnSync('bash', shArgs, { cwd: repo, encoding: 'utf8' })
  const line = (r.stdout || '').trim().split('\n').pop() || (r.stderr || '').trim()
  if (r.status === 0) return { ok: true }
  if (r.status === 3) return { ok: false, status: 'BASE_MOVED', current: line.split(' ')[1] || '' }
  if (r.status === 5) return { ok: false, status: 'BLOCKED_RED_MAIN', reason: 'main-red.lock appeared before the fast-forward' }
  return { ok: false, status: 'FF_FAILED', reason: line || `ref update exited ${r.status}` }
}

/** Snapshot of an existing red lock (inode + exact content), or null when absent / unreadable. */
export function snapshotRedLock(lockFile) {
  try {
    const st = statSync(lockFile, { bigint: true })
    return { ino: st.ino.toString(), content: readFileSync(lockFile, 'utf8') }
  } catch { return null }
}

/** BH20-02: a --clear-red-lock waiver covers ONLY the exact lock observed at preflight; a new/rewritten lock is not waived. */
export function isWaivedRedLock(lockFile, waived) {
  if (!waived) return false
  const cur = snapshotRedLock(lockFile)
  return !!cur && cur.ino === waived.ino && cur.content === waived.content
}

function stampNote(repo, baseSha, tipSha, gateCmd, idEnv) {
  const tree = git(repo, ['rev-parse', '--verify', `${tipSha}^{tree}`]).out
  const digest = createHash('sha256').update(`${baseSha}|${tipSha}|${tree}|${gateCmd}`).digest('hex')
  git(repo, ['notes', '--ref=refs/notes/merge-gate', 'add', '-f', '-m', `merge-gate: PASS ${digest} ${tree}`, tipSha], { env: idEnv, allowFail: true })
}

export const MERGE_HOOK_ENV_KEYS = ['KOVO_MERGE_AUTO_PUSH', 'KOVO_MERGE_AUTO_SYNC_FARM']
/** Read the post-landing opt-ins once, then delete them so no gate / child test / temp-repo run inherits them. */
export function consumeMergeHookEnv(env = process.env) {
  const out = { push: env.KOVO_MERGE_AUTO_PUSH === '1', syncWarmFarm: env.KOVO_MERGE_AUTO_SYNC_FARM === '1' }
  for (const k of MERGE_HOOK_ENV_KEYS) delete env[k]
  return out
}

/**
 * Programmatic entry. deps (all optional, injectable for hermetic tests):
 *   gate({ baseSha, tipSha, label, branches, hint: 'any'|'remote'|'local' }) => Promise<{ ok, unavailable?, host?, logPath? }>
 *   kernelReview({ repo, worktree, base, branch }) => { ok, note? }
 *   now() => ms
 */
export async function runMergeBatch(rawOpts, deps = {}) {
  const envHooks = consumeMergeHookEnv()
  const repo = resolve(rawOpts.repo || git(process.cwd(), ['rev-parse', '--show-toplevel']).out)
  const opts = {
    repo, base: rawOpts.base || 'main', remoteGate: rawOpts.remoteGate || 'auto', clearRedLock: !!rawOpts.clearRedLock,
    push: !!rawOpts.push || envHooks.push,
    syncWarmFarm: !!rawOpts.syncWarmFarm || envHooks.syncWarmFarm,
    dryRun: !!rawOpts.dryRun,
    stateDir: rawOpts.stateDir || process.env.KOVO_GATE_STATE_DIR || join(homedir(), '.config', 'kovo'),
    opusReview: rawOpts.opusReview !== false && process.env.KOVO_NO_OPUS_REVIEW !== '1',
  }
  opts.queueFile = rawOpts.queueFile || process.env.KOVO_REVIEW_QUEUE_FILE || join(opts.stateDir, 'review-queue.json')
  const now = deps.now || Date.now
  const t0 = now()
  const gate = deps.gate || makeDefaultGate(opts)
  const remotePlacement = !process.env.KOVO_MERGE_BATCH_GATE_CMD && opts.remoteGate !== 'off'
  // Injected gates (tests) never probe the real pool unless a picker is injected too.
  const bisectHosts = deps.pickBisectHosts || (deps.gate || !remotePlacement ? async () => null : () => defaultBisectHosts())
  const kernelReview = deps.kernelReview || defaultKernelReview
  const opusReview = deps.opusReview || defaultOpusReview
  const opusCleared = new Map() // branch sha -> 'PASS' | 'SKIP' | 'DEGRADED_ASYNC' (reviewed once; bisect/re-gates reuse it)
  const opusFindings = [] // structured P0 findings per ejected branch set, for coordinator auto-dispatch
  const gateCmd = process.env.KOVO_MERGE_BATCH_GATE_CMD || DEFAULT_GATE_CMD
  const idEnv = identityEnv(repo)
  const branchNames = [...new Set(rawOpts.branches || [])]
  const order = branchNames // summary rows follow input order, not landing order
  const results = new Map()
  // `logPath` (gate log of a failed row) lets kovo-dispatch --auto-repair summarize + classify the bounce.
  const set = (name, status, sha = '', note = '', logPath = '') => {
    results.set(name, { branch: name, status, sha, elapsedMs: now() - t0, note, ...(logPath ? { logPath } : {}) })
  }
  let gateCalls = 0
  let landings = 0
  const summary = () => ({ base: opts.base, baseSha: revParse(repo, opts.base), dryRun: opts.dryRun, gateCalls, landings, elapsedMs: now() - t0,
    results: order.map((n) => results.get(n) || { branch: n, status: 'UNRESOLVED', sha: '', elapsedMs: now() - t0, note: 'internal: no verdict recorded' }),
    merged: order.filter((n) => ['MERGED', 'WOULD_MERGE'].includes(results.get(n)?.status)),
    failed: order.filter((n) => results.get(n)?.status === 'GATE_FAILED'),
    opusFindings, ...(Object.keys(hooks).length ? { hooks } : {}) })
  let hooks = {}

  // --- Step 1: preflight ------------------------------------------------------------------------
  const lockFile = join(opts.stateDir, 'main-red.lock')
  const redWhy = () => describeRedLock(lockFile) // reason + structured failed_jobs / failed_tests
  const blockRed = (group, ctx) => {
    const note = `${ctx} (${redWhy()}); ${opts.base} not moved — fix base and re-run with --clear-red-lock`
    for (const b of group) set(b.name, 'BLOCKED_RED_MAIN', b.sha, note)
  }
  // BH20-02: --clear-red-lock waives only this exact snapshot (null when no lock existed: any later lock blocks).
  const waivedRedLock = opts.clearRedLock ? snapshotRedLock(lockFile) : null
  if (existsSync(lockFile) && !opts.clearRedLock) {
    const why = redWhy()
    for (const n of branchNames) set(n, 'BLOCKED_RED_MAIN', '', `main is locked red (${why}); fix base and re-run with --clear-red-lock`)
    return summary()
  }
  const startBase = revParse(repo, opts.base)
  if (!startBase) throw new Error(`base ref '${opts.base}' does not resolve to a commit`)
  const pending = []
  for (const name of branchNames) {
    const sha = revParse(repo, rawOpts.pins?.[name] || name) // --from-queue: exactly the claimed SHA
    if (!sha) set(name, 'MISSING', '', 'branch does not resolve')
    else if (isAncestor(repo, sha, startBase)) set(name, 'NOOP', sha, `already in ${opts.base}`)
    else pending.push({ name, sha })
  }
  const candidates = []
  if (pending.length) {
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(repo, ['worktree', 'add', '--quiet', '--detach', wt, startBase])
      for (const b of pending) {
        const pre = git(wt, ['rev-parse', 'HEAD']).out
        if (!git(wt, ['merge', '--no-edit', '-q', '-m', `Merge ${b.name} (merge batch preflight)`, b.sha], { env: idEnv, allowFail: true }).ok) {
          git(wt, ['merge', '--abort'], { allowFail: true }); git(wt, ['reset', '--hard', '-q', pre], { allowFail: true })
          set(b.name, 'CONFLICT_DEFERRED', b.sha, 'conflicts with an earlier batch branch; re-queue after this batch')
          continue
        }
        const kr = await kernelReview({ repo, worktree: wt, base: pre, branch: b.name })
        if (!kr.ok) {
          git(wt, ['reset', '--hard', '-q', pre])
          set(b.name, 'BLOCKED_KERNEL_REVIEW', b.sha, kr.note || 'independent kernel review lane (R3-05) required')
          continue
        }
        candidates.push(b)
      }
    } finally {
      git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
  }

  // Tree+base-bound premerge review notes clear ONLY the redundant seam review; gate + R3-05 always run.
  for (const b of opts.opusReview ? candidates : []) {
    const opusReviewSha = rawOpts.opusReviewShas?.[b.name] || null
    if (verifyPremergeReview({ repo, branchSha: b.sha, baseSha: startBase, opusReviewSha }).ok) opusCleared.set(b.sha, 'PREMERGE_NOTE')
  }

  // --- Step 2/3: speculative gate + parallel binary bisect ----------------------------------------
  const state = { base: startBase }
  const label = (group) => `merge-batch-${group.length}-${slug(group[0].name)}`
  async function test(group, hint, host) {
    const baseSha = state.base
    const built = buildTip(repo, baseSha, group, idEnv)
    for (const c of built.conflicts) set(c.name, 'CONFLICT_DEFERRED', c.sha, `conflicts on ${short(baseSha)}`)
    if (!built.included.length) return { group: [], pass: false }
    if (built.tip === baseSha) { for (const b of built.included) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`); return { group: [], pass: false } }
    gateCalls += 1
    const review = opts.opusReview && built.included.some((b) => !opusCleared.has(b.sha))
    // The Opus seam review runs IN PARALLEL with the gate, so it adds ~0s wall-clock.
    const [g, rv] = await Promise.all([
      gate({
        baseSha, tipSha: built.tip, label: label(built.included), hint, ...(host ? { host } : {}),
        branches: built.included.map((b) => b.name),
      }),
      review ? opusReview({ repo, baseSha, tipSha: built.tip, queueFile: opts.queueFile, branches: built.included.map((b) => b.name) }) : null,
    ])
    const res = { group: built.included, baseSha, tip: built.tip, pass: !!g.ok, unavailable: !!g.unavailable, logPath: g.logPath || '', host: g.host || '' }
    if (rv?.verdict === 'BLOCK') return { ...res, pass: false, opusBlock: (rv.findings || []).filter((f) => f.severity === 'P0' && !f.overridden) }
    if (rv) for (const b of built.included) opusCleared.set(b.sha, rv.skipped ? 'SKIP' : rv.verdict)
    return res
  }
  /**
   * Eject only the branch(es) blamed for un-overridden P0 findings, then re-run the clean rest. When a
   * finding has null blame (external seam), the rest is isolated by per-branch bisect re-tests instead of
   * being ejected wholesale; a single-branch group is always its own culprit.
   */
  function ejectOpus(res, retries) {
    const blame = res.group.length > 1 && res.opusBlock.length ? blameBranches(repo, res.baseSha, res.tip, res.group, res.opusBlock) : null
    const plan = planOpusEjection(res.group, res.opusBlock, blame)
    for (const { branch: b, findings: fs } of plan.ejected) {
      set(b.name, 'BLOCKED_OPUS_REVIEW', b.sha, `opus P0: ${fs.map((f) => `${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''}`).join(', ') || 'unattributed'}`)
      opusFindings.push({ branch: b.name, sha: b.sha, findings: fs })
    }
    if (!plan.isolate) return solve(plan.rest, false, retries)
    process.stderr.write(`merge-batch: ${blame.unattributed.length} opus P0 finding(s) unattributable to one branch; `
      + `isolating ${plan.rest.length} branch(es) with per-branch re-tests\n`)
    return plan.rest.length > 1 ? bisect(plan.rest, retries) : solve(plan.rest, false, retries)
  }
  const opusNote = (b) => (opusCleared.has(b.sha) ? `; opus=${opusCleared.get(b.sha)}` : '')
  async function land(res, externalRetries) {
    let external = false
    if (!opts.dryRun) {
      const actual = revParse(repo, opts.base)
      if (actual !== state.base) { state.base = actual; external = true } // someone else pushed while we gated
    }
    if (res.baseSha !== state.base) { // base moved since this tip was built: re-merge + re-gate (never land an ungated tree)
      if (!external) return solve(res.group, false, externalRetries) // our own sibling landing
      if (externalRetries <= 0) { for (const b of res.group) set(b.name, 'BASE_MOVED', b.sha, `${opts.base} kept moving (${short(state.base)}); re-run`); return }
      return solve(res.group, false, externalRetries - 1)
    }
    const names = res.group.map((b) => b.name).join(',')
    if (opts.dryRun) {
      state.base = res.tip
      for (const b of res.group) set(b.name, 'WOULD_MERGE', res.tip, `dry-run tip ${short(res.tip)}${opusNote(b)}`)
      return
    }
    // BH16-02: main may have been locked red (CI failure, ci-auto-heal, --set-red-lock) while this tip
    // gated. Never land onto red main: re-check right before stamp + fast-forward (and again under the flock).
    // --clear-red-lock waives only the preflight snapshot (BH20-02); a new or rewritten lock still blocks.
    if (existsSync(lockFile) && !isWaivedRedLock(lockFile, waivedRedLock)) {
      blockRed(res.group, 'main became locked red while the gate ran'); return
    }
    stampNote(repo, res.baseSha, res.tip, gateCmd, idEnv)
    const ff = fastForward(repo, opts.base, res.baseSha, res.tip, `batch [${names}]`, lockFile, waivedRedLock)
    if (ff.status === 'BLOCKED_RED_MAIN') { blockRed(res.group, 'main became locked red during the fast-forward'); return }
    if (ff.ok) {
      state.base = res.tip
      landings += 1
      for (const b of res.group) set(b.name, 'MERGED', res.tip, `${res.host ? `gate@${res.host}` : 'gated'}; batch of ${res.group.length}${opusNote(b)}`)
      return
    }
    if (ff.status === 'BASE_MOVED' && externalRetries > 0) {
      state.base = ff.current || revParse(repo, opts.base)
      return solve(res.group, false, externalRetries - 1)
    }
    for (const b of res.group) set(b.name, ff.status, b.sha, ff.reason || `${opts.base} moved during gate`)
  }
  function fail(res) {
    const status = res.unavailable ? 'GATE_UNAVAILABLE' : 'GATE_FAILED'
    const note = res.unavailable
      ? `remote gate unreachable (${res.host})`
      : `gate failed${res.host ? ` @${res.host}` : ''}; log: ${res.logPath || '-'}`
    for (const b of res.group) set(b.name, status, b.sha, note, res.logPath)
  }
  async function bisect(group, retries) {
    const mid = Math.ceil(group.length / 2)
    const halves = [group.slice(0, mid), group.slice(mid)]
    // Both halves speculate in parallel on the same base: top-2 pool nodes (worker-1 + worker-2), else remote/local.
    const hosts = await bisectHosts()
    const [l, r] = await Promise.all([test(halves[0], 'remote', hosts?.[0]), test(halves[1], 'local', hosts?.[1])])
    for (const res of [l, r]) if (res.group.length && res.pass) await land(res, retries)
    for (const res of [l, r]) {
      if (!res.group.length || res.pass) continue
      if (res.opusBlock) await ejectOpus(res, retries)
      else if (res.unavailable) fail(res)
      else if (res.group.length === 1) fail(res)
      else await bisect(res.group, retries)
    }
  }
  async function solve(group, knownFailing, retries) {
    if (!group.length) return
    if (!knownFailing) {
      const res = await test(group, 'any')
      if (!res.group.length) return
      if (res.opusBlock) return ejectOpus(res, retries)
      if (res.pass) return land(res, retries)
      if (res.unavailable || res.group.length === 1) return fail(res)
      group = res.group
    }
    return bisect(group, retries)
  }
  await solve(candidates, false, 1)

  // --- Post-landing housekeeping ------------------------------------------------------------------
  if (landings > 0 && !opts.dryRun) {
    if (isWaivedRedLock(lockFile, waivedRedLock)) { try { unlinkSync(lockFile) } catch { /* already cleared */ } }
    const sync = join(repo, 'scripts', 'sync-remote-main.mjs')
    if (existsSync(sync) && !deps.skipSync) {
      try { spawn(process.execPath, [sync, '--async'], { cwd: repo, detached: true, stdio: 'ignore' }).unref() } catch { /* best-effort */ }
    }
    hooks = runPostLandingHooks(opts, deps)
  }
  return summary()
}

/**
 * Opt-in post-landing hooks (only after <base> fast-forwarded on a PASS gate; never on --dry-run). Both
 * are non-fatal — the landing already happened — so a rejected push or an offline warm-farm host
 * (sync-warm-farm.sh exit 75) only warns. Returns `{ push?: 'ok'|'failed', sync?: 'ok'|'offline'|'failed' }`.
 * deps.runHook(cmd, args, { cwd }) => { status, stderr } is the test seam.
 */
export function runPostLandingHooks(opts, deps = {}) {
  const spawnHook = (cmd, args, o) =>
    spawnSync(cmd, args, { ...o, env: ensureKovoTmpEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  const run = deps.runHook || spawnHook
  const warn = deps.warn || ((m) => process.stderr.write(`merge-batch: warning: ${m}\n`))
  const out = {}
  if (opts.push) {
    const p = run('git', ['push', 'origin', opts.base], { cwd: opts.repo })
    out.push = p.status === 0 ? 'ok' : 'failed'
    const why = String(p.stderr || '').trim().split('\n').slice(-1)[0]
    if (p.status !== 0) warn(`--push: git push origin ${opts.base} failed (rc=${p.status}): ${why}; landed locally — push manually`)
  }
  if (opts.syncWarmFarm) {
    const bin = process.env.KOVO_SYNC_WARM_FARM_BIN || join(SCRIPT_DIR, 'sync-warm-farm.sh')
    const r = run('bash', [bin, '--ref', opts.base], { cwd: opts.repo })
    out.sync = r.status === 0 ? 'ok' : r.status === 75 ? 'offline' : 'failed'
    const line = String(r.stdout || '').trim().split('\n').slice(-1)[0]
    if (line) (deps.info || ((m) => process.stderr.write(`${m}\n`)))(line) // `sync-warm-farm: SYNCED ... bytes=N`
    if (out.sync === 'offline') warn('--sync-warm-farm: warm-farm host unreachable; skipped (local merge unaffected)')
    else if (out.sync === 'failed') warn(`--sync-warm-farm: sync-warm-farm.sh exited ${r.status}; local merge unaffected`)
  }
  return out
}

export function formatTable(s) {
  const rows = [['BRANCH', 'STATUS', 'SHA', 'ELAPSED', 'NOTE'], ...s.results.map((r) => [r.branch, r.status, short(r.sha), `${(r.elapsedMs / 1000).toFixed(1)}s`, r.note])]
  const w = [0, 1, 2, 3].map((i) => Math.max(...rows.map((r) => r[i].length)))
  const lines = rows.map((r) => r.map((c, i) => (i < 4 ? c.padEnd(w[i]) : c)).join(' | ').trimEnd())
  if (s.opusFindings?.length) lines.push(`merge-batch: opus-review P0 findings: ${JSON.stringify(s.opusFindings)}`)
  if (s.hooks) lines.push(`merge-batch: post-landing ${Object.entries(s.hooks).map(([k, v]) => `${k}=${v}`).join(' ')}`)
  lines.push(`merge-batch: ${s.merged.length}/${s.results.length} landed on ${s.base}@${short(s.baseSha)} with ${s.gateCalls} gate run(s) in ${(s.elapsedMs / 1000).toFixed(1)}s${s.dryRun ? ' (dry-run)' : ''}`)
  return `${lines.join('\n')}\n`
}

export function parseArgs(argv) {
  const o = { branches: [], base: 'main', remoteGate: 'auto', clearRedLock: false, push: false, dryRun: false, json: false, help: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const val = () => { const v = argv[++i]; if (!v || v.startsWith('--')) throw new Error(`${a} requires a value`); return v }
    if (a === '-h' || a === '--help') o.help = true
    else if (a === '--base') o.base = val()
    else if (a.startsWith('--base=')) o.base = a.slice(7)
    else if (a === '--remote-gate') o.remoteGate = val()
    else if (a.startsWith('--remote-gate=')) o.remoteGate = a.slice(14)
    else if (a === '--clear-red-lock') o.clearRedLock = true
    else if (a === '--push') o.push = true
    else if (a === '--sync-warm-farm') o.syncWarmFarm = true
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--no-opus-review') o.opusReview = false
    else if (a === '--json') o.json = true
    else if (a === '--from-queue') o.fromQueue = true
    else if (a.startsWith('-')) throw new Error(`unknown flag: ${a}`)
    else o.branches.push(a)
  }
  if (!['auto', 'force', 'off'].includes(o.remoteGate)) throw new Error(`invalid --remote-gate '${o.remoteGate}' (expected auto|force|off)`)
  if (o.fromQueue && o.branches.length) throw new Error('--from-queue takes no explicit branches')
  if (!o.help && !o.fromQueue && !o.branches.length) throw new Error('at least one branch is required')
  return o
}

/**
 * Rolling-train consumer: atomically claim every ready queue ticket, run ONE batch pinned to the claimed
 * SHAs, then settle each claim from its verdict. A crash before verdicts returns the claims to the queue.
 */
export async function runQueuedBatch(o, deps = {}, queueOpts = {}) {
  const claimed = dequeueReadyBatch(queueOpts)
  if (!claimed.length) {
    return { base: o.base || 'main', dryRun: !!o.dryRun, gateCalls: 0, landings: 0, elapsedMs: 0, results: [], merged: [], failed: [],
      opusFindings: [], queue: { dequeued: 0, settled: null } }
  }
  const pins = Object.fromEntries(claimed.map((c) => [c.branch, c.sha]))
  const opusReviewShas = Object.fromEntries(claimed.filter((c) => c.opusReviewSha).map((c) => [c.branch, c.opusReviewSha]))
  let s
  try {
    s = await runMergeBatch({ ...o, branches: claimed.map((c) => c.branch), pins, opusReviewShas }, deps)
  } catch (err) {
    releaseClaims(claimed, queueOpts)
    throw err
  }
  return { ...s, queue: { dequeued: claimed.length, settled: applyBatchResults(claimed, s.results, queueOpts) } }
}

async function main(argv) {
  let o
  try { o = parseArgs(argv) } catch (e) { process.stderr.write(`merge-batch: ${e.message}\n${USAGE}`); return 2 }
  if (o.help) { process.stdout.write(USAGE); return 0 }
  const s = o.fromQueue ? await runQueuedBatch(o) : await runMergeBatch(o)
  process.stdout.write(o.json ? `${JSON.stringify(s)}\n` : formatTable(s))
  return s.results.every((r) => ['MERGED', 'WOULD_MERGE', 'NOOP'].includes(r.status)) ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`merge-batch: fatal: ${err?.message ?? err}\n`)
    process.exitCode = 2
  })
}
