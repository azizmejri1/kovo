#!/usr/bin/env node
/**
 * sync-remote-main: incremental post-merge sync of refs/heads/<branch> to every remote pool node
 * (KOVO_COMPUTE_POOL / compute-pool.json / DEFAULT_POOL, via pool-scheduler.mjs). Per node:
 *   1. ONE ssh call reads the remote branch SHA, checked-out ref, and recorded package-lock hashes.
 *   2. equal -> UP_TO_DATE; remote ancestor -> incremental bundle `^remote target`; remote unknown or
 *      missing -> full bundle; remote ahead -> REMOTE_AHEAD (never rewinds); diverged -> DIVERGED (--force).
 *   3. scp bundle, `git fetch --force <bundle> ...:refs/remotes/local-sync/<branch>`, then `reset --hard`
 *      (checked out) or CAS `update-ref`; a concurrent remote move fails closed (remote_moved).
 *   4. Detached, non-fatal `npm ci --no-audit --no-fund` ONLY when a lockfile hash drifted.
 * A per-host lockfile coalesces back-to-back merges (busy -> COALESCED + pending request, re-synced by the
 * holder). `--async` re-spawns detached (-> sync-remote.log). Exit: 0 ok/skip, 1 host error, 2 usage.
 * Low priority: the heavy git work (local `git bundle create` via `lowPriorityArgv`; remote `git fetch`,
 * `reset --hard`, and the detached `npm ci` via `$LP` in the apply script) runs under `nice -n 10 ionice -c 2 -n 7`
 * when those tools exist (bare command otherwise), so background syncs never spike interactive latency.
 */
import { spawn } from 'node:child_process'
import { accessSync, constants as fsConstants } from 'node:fs'
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DEFAULT_REMOTE_REPO_DIR,
  PoolConfigError,
  REMOTE_PATH_PREFIX,
  loadPoolConfig,
  remotePathExpr,
  shellQuote,
  validateBranchName,
  validateRemoteRepoDir,
  validateSha,
} from './pool-scheduler.mjs'

export const USAGE_EXIT_CODE = 2
export const DEFAULT_CONNECT_TIMEOUT_SEC = 4
export const STALE_LOCK_MS = 10 * 60_000
export const MAX_COALESCE_ROUNDS = 5
export const LOCK_FILES = Object.freeze(['package-lock.json', 'worker/package-lock.json'])
/** Bundle stamp (`build/.kovo-build-sha`: full sha the remote build/ was produced from; pool-scheduler reads it). */
export const BUILD_SHA_STAMP = 'build/.kovo-build-sha'
/** Frontend/SSR bundle inputs (mirrors merge-stream.sh UI_BUILD_INPUT_RE): touching one invalidates build/. */
export const UI_BUILD_INPUT_RE_SRC =
  '^src/(components|routes|styles|root\\.tsx|app\\.css|entry\\.|findings-view)|^(vite|react-router|tsconfig)\\.config|^package\\.json'
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const SCRIPT_PATH = fileURLToPath(import.meta.url)
const USAGE = `usage: node scripts/sync-remote-main.mjs [--sha <sha>] [--branch main] [--host <host>] [--remote-repo <path>] [--async] [--dry-run] [--force] [--json]\n`

export function stateDir(env = process.env) {
  return env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
}

export function parseArgs(argv) {
  const opts = { branch: 'main', async: false, dryRun: false, force: false, json: false, help: false }
  const takes = { '--sha': 'sha', '--branch': 'branch', '--host': 'host', '--remote-repo': 'remoteRepo' }
  const flags = { '--async': 'async', '--dry-run': 'dryRun', '--force': 'force', '--json': 'json', '-h': 'help', '--help': 'help' }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (flags[a]) opts[flags[a]] = true
    else if (!takes[a]) throw new PoolConfigError(`unknown argument ${JSON.stringify(a)}`)
    else if (i + 1 >= argv.length) throw new PoolConfigError(`${a} requires a value`)
    else opts[takes[a]] = argv[++i]
  }
  validateBranchName(opts.branch)
  if (opts.sha !== undefined) validateSha(opts.sha, '--sha')
  if (opts.host !== undefined && !HOST_RE.test(opts.host)) throw new PoolConfigError(`invalid --host ${JSON.stringify(opts.host)}`)
  if (opts.remoteRepo !== undefined) validateRemoteRepoDir(opts.remoteRepo)
  return opts
}

/** Remote targets: --host overrides the pool; otherwise every non-local pool node. */
export function resolveTargets(opts, { env = process.env, loadPool = loadPoolConfig } = {}) {
  const nodes = opts.host ? [{ name: opts.host, host: opts.host, local: false }] : loadPool({ env }).filter((n) => !n.local)
  return nodes.map((n) => ({ name: n.name, host: n.host ?? n.name, repoDir: opts.remoteRepo ?? n.repoDir ?? DEFAULT_REMOTE_REPO_DIR }))
}

/** Default runner: { code, stdout, stderr }, never rejects. */
export function defaultRun(cmd, args, { env = process.env } = {}) {
  return new Promise((r) => {
    let child
    try {
      child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      r({ code: null, stdout: '', stderr: String(err?.code ?? err) })
      return
    }
    let [stdout, stderr] = ['', '']
    child.stdout.on('data', (c) => (stdout += c))
    child.stderr.on('data', (c) => (stderr = (stderr + c).slice(-4096)))
    child.on('error', (err) => r({ code: null, stdout, stderr: String(err?.code ?? err) }))
    child.on('close', (code) => r({ code, stdout, stderr }))
  })
}

const sshOpts = (sec) => ['-o', `ConnectTimeout=${sec}`, '-o', 'BatchMode=yes']

/** Remote shell prelude: `$LP` = `nice -n 10 ionice -c 2 -n 7` when both exist on the node, else empty. */
export const REMOTE_LOW_PRIORITY_SH =
  'LP=; command -v nice >/dev/null 2>&1 && command -v ionice >/dev/null 2>&1 && LP="nice -n 10 ionice -c 2 -n 7"'

const onPathCache = new Map()
/** PATH lookup for an executable, probed once per binary per process. */
function onPath(bin, env = process.env) {
  if (!onPathCache.has(bin)) {
    const hit = String(env.PATH ?? '')
      .split(delimiter)
      .some((dir) => {
        if (!dir) return false
        try {
          accessSync(join(dir, bin), fsConstants.X_OK)
          return true
        } catch (err) {
          if (err?.code !== 'ENOENT' && err?.code !== 'EACCES' && err?.code !== 'ENOTDIR') throw err
          return false // not executable in this PATH entry; keep looking
        }
      })
    onPathCache.set(bin, hit)
  }
  return onPathCache.get(bin)
}

/** `{ cmd, args }` prefixed with `nice -n 10` / `ionice -c 2 -n 7` (each only when on PATH, Linux only). */
export function lowPriorityArgv(cmd, args, { platform = process.platform, has = onPath } = {}) {
  if (platform !== 'linux') return { cmd, args }
  const prefix = [...(has('nice') ? ['nice', '-n', '10'] : []), ...(has('ionice') ? ['ionice', '-c', '2', '-n', '7'] : [])]
  return prefix.length ? { cmd: prefix[0], args: [...prefix.slice(1), cmd, ...args] } : { cmd, args }
}

export function buildQueryScript({ repoDir, branch }) {
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `cd ${remotePathExpr(repoDir)} 2>/dev/null && git rev-parse --git-dir >/dev/null 2>&1 || { echo REPO=missing; exit 0; }`,
    'echo REPO=ok',
    `echo "SHA=$(git rev-parse -q --verify ${shellQuote(`refs/heads/${branch}^{commit}`)} || echo none)"`,
    'echo "CHECKED_OUT=$(git symbolic-ref -q HEAD || echo detached)"',
    'S="$(git rev-parse --git-dir)/kovo-sync-deps"',
    // Recorded hashes = stamp from the last successful npm ci, else the installed tree's lockfiles.
    `if [ -s "$S" ]; then echo "DEPS=$(cat "$S")"; else echo "DEPS=${LOCK_FILES.map((f) => `$(git hash-object ${shellQuote(f)} 2>/dev/null || echo none)`).join(',')}"; fi`,
  ].join('\n')
}

export function parseQuery(stdout) {
  const kv = Object.fromEntries(String(stdout).split('\n').map((l) => l.trim().match(/^([A-Z_]+)=(.*)$/)).filter(Boolean).map((m) => [m[1], m[2]]))
  if (kv.REPO !== 'ok' && kv.REPO !== 'missing') return null
  if (kv.REPO === 'missing') return { repo: 'missing' }
  const sha = /^[0-9a-f]{40}$/.test(kv.SHA ?? '') ? kv.SHA : null
  const deps = (kv.DEPS ?? '').split(',')
  return { repo: 'ok', sha, checkedOut: kv.CHECKED_OUT ?? 'detached', deps: LOCK_FILES.map((_, i) => deps[i] || 'none') }
}

/** Decide UP_TO_DATE / incremental / full / skip from remote + local ancestry. */
export async function planSync({ remote, targetSha, repoRoot, run, force = false }) {
  if (remote.sha === targetSha) return { status: 'UP_TO_DATE' }
  if (!remote.sha) return { status: 'SYNC', mode: 'full', prereq: null }
  const git = (...a) => run('git', ['-C', repoRoot, ...a])
  if ((await git('cat-file', '-e', `${remote.sha}^{commit}`)).code !== 0) return { status: 'SYNC', mode: 'full', prereq: null }
  if ((await git('merge-base', '--is-ancestor', remote.sha, targetSha)).code === 0) return { status: 'SYNC', mode: 'incremental', prereq: remote.sha }
  if ((await git('merge-base', '--is-ancestor', targetSha, remote.sha)).code === 0) return { status: 'REMOTE_AHEAD' }
  if (!force) return { status: 'DIVERGED' }
  const mb = await git('merge-base', remote.sha, targetSha)
  const base = mb.stdout.trim()
  return /^[0-9a-f]{40}$/.test(base) ? { status: 'SYNC', mode: 'incremental', prereq: base } : { status: 'SYNC', mode: 'full', prereq: null }
}

export async function localLockHashes({ repoRoot, targetSha, run }) {
  const out = []
  for (const f of LOCK_FILES) {
    const r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', `${targetSha}:${f}`])
    out.push(r.code === 0 ? r.stdout.trim() : 'none')
  }
  return out
}

export function depsDrift(local, remoteDeps) {
  return LOCK_FILES.map((_, i) => local[i] !== 'none' && local[i] !== remoteDeps[i])
}

export function buildApplyScript({ repoDir, branch, remoteBundle, bundleRef, oldSha, targetSha, checkedOut, drift, stamp }) {
  const br = shellQuote(`refs/heads/${branch}`)
  const syncRef = shellQuote(`refs/remotes/local-sync/${branch}`)
  const lines = [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    'set -e',
    `B=${shellQuote(remoteBundle)}; trap 'rm -f "$B"' EXIT`,
    `cd ${remotePathExpr(repoDir)}`,
    `$LP git fetch --force -q "$B" ${shellQuote(`${bundleRef}:refs/remotes/local-sync/${branch}`)}`,
    `[ "$(git rev-parse ${syncRef})" = ${shellQuote(targetSha)} ] || { echo sync_ref_mismatch >&2; exit 4; }`,
    // Compare-and-swap: a concurrent writer moved the branch since the query -> fail closed.
    `CUR="$(git rev-parse -q --verify ${br} || true)"; [ "$CUR" = ${shellQuote(oldSha ?? '')} ] || { echo remote_moved >&2; exit 5; }`,
    checkedOut === `refs/heads/${branch}`
      ? `$LP git reset -q --hard ${syncRef}`
      : `git update-ref ${br} ${syncRef}${oldSha ? ` ${shellQuote(oldSha)}` : ''}`,
    'G="$(git rev-parse --git-dir)"',
  ]
  if (checkedOut === `refs/heads/${branch}` && oldSha) {
    // BH7-11: the checkout moved under build/. Carry the stamp forward ONLY when it proves build/ came
    // from the old tip and no UI/SSR build input changed; otherwise it stays stale (never re-linked).
    const old = shellQuote(oldSha)
    const stampFile = shellQuote(BUILD_SHA_STAMP)
    lines.push(
      `if [ -f ${stampFile} ] && [ "$(head -n1 ${stampFile} 2>/dev/null | tr -d '[:space:]')" = ${old} ] && ` +
        `! git diff --name-only ${old} ${shellQuote(targetSha)} | grep -Eq ${shellQuote(UI_BUILD_INPUT_RE_SRC)}; then ` +
        `printf '%s\\n' ${shellQuote(targetSha)} > ${stampFile}; fi`,
    )
  }
  const stampCmd = `printf '%s\\n' ${shellQuote(stamp.join(','))} > "$G/kovo-sync-deps"`
  if (!drift.some(Boolean)) return [...lines, stampCmd, 'echo NPM=skipped'].join('\n')
  const ci = LOCK_FILES.map((f, i) => (drift[i] ? `(cd ${shellQuote(f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '.')} && npm ci --no-audit --no-fund)` : null)).filter(Boolean)
  // Remote mkdir-lock: overlapping syncs never run two `npm ci` in one tree (stale after 30 min).
  const L = '"$G/kovo-sync-npm.lock"'
  const bg = `find ${L} -maxdepth 0 -mmin +30 -exec rmdir {} + 2>/dev/null; mkdir ${L} 2>/dev/null || exit 0; trap 'rmdir ${L}' EXIT; ${ci.join(' && ')} && ${stampCmd}`
  const nohup = `$LP nohup sh -c ${shellQuote(`G="$1"; ${bg}`)} sh "$G" </dev/null >"$G/kovo-sync-npm.log" 2>&1 &`
  return [...lines, nohup, 'echo NPM=triggered'].join('\n')
}

/** Per-host lock: { acquired: true, release } or { acquired: false } after recording a pending request. */
export function acquireHostLock(host, { dir, sha = '', now = Date.now(), isAlive = pidAlive, recordPending = true } = {}) {
  mkdirSync(dir, { recursive: true })
  const path = join(dir, `sync-remote-${host}.lock`)
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(path, 'wx')
      writeFileSync(fd, `${process.pid} ${now}\n`)
      closeSync(fd)
      return { acquired: true, path, release: () => rmSync(path, { force: true }) }
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      const [pid, ts] = readFileSafe(path).trim().split(/\s+/).map(Number)
      if (Number.isFinite(pid) && isAlive(pid) && Number.isFinite(ts) && now - ts < STALE_LOCK_MS) {
        if (recordPending) writeFileSync(`${path}.pending`, `${sha}\n`)
        return { acquired: false, path }
      }
      rmSync(path, { force: true }) // stale or dead holder: steal once
    }
  }
  return { acquired: false, path }
}

/** Consume a pending request: undefined = none, '' = re-resolve branch tip, else requested sha. */
export function takePending(lockPath) {
  const p = `${lockPath}.pending`
  if (!existsSync(p)) return undefined
  const v = readFileSafe(p).trim()
  rmSync(p, { force: true })
  return v
}

function readFileSafe(p) {
  try {
    return readFileSync(p, 'utf8')
  } catch (err) {
    if (err?.code === 'ENOENT') return '' // lock/pending vanished between checks: treat as empty
    throw err
  }
}

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

async function resolveTarget({ sha, branch, repoRoot, run }) {
  const ref = sha ? `${sha}^{commit}` : `refs/heads/${branch}^{commit}`
  let r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', ref])
  if (r.code !== 0 && !sha) r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', 'HEAD^{commit}'])
  const out = r.stdout.trim()
  if (r.code !== 0 || !/^[0-9a-f]{40}$/.test(out)) throw new PoolConfigError(`cannot resolve local ${sha ?? branch}`)
  return out
}

/** One sync pass for one target node. Never throws; returns a structured result. */
export async function syncHost(target, { branch, targetSha, repoRoot, dryRun, force, run, connectSec, sshBin, scpBin, tmpRoot }) {
  const started = Date.now()
  const base = { host: target.host, repoDir: target.repoDir, targetSha }
  const done = (o) => ({ ...base, ...o, ms: Date.now() - started })
  const q = await run(sshBin, [...sshOpts(connectSec), '--', target.host, buildQueryScript({ repoDir: target.repoDir, branch })])
  const remote = q.code === 0 ? parseQuery(q.stdout) : null
  if (!remote) return done({ status: 'ERROR', error: q.code === 0 ? 'unparseable_query' : 'ssh_unreachable' })
  if (remote.repo === 'missing') return done({ status: 'ERROR', error: 'remote_repo_missing' })
  const plan = await planSync({ remote, targetSha, repoRoot, run, force })
  const local = await localLockHashes({ repoRoot, targetSha, run })
  const drift = depsDrift(local, remote.deps)
  const info = { remoteSha: remote.sha, depsDrift: Object.fromEntries(LOCK_FILES.map((f, i) => [f, drift[i]])) }
  if (plan.status !== 'SYNC') return done({ status: plan.status, ...info })
  const bundleRef = `refs/kovo-sync/${target.host}-${process.pid}`
  if (dryRun) return done({ status: 'PLANNED', mode: plan.mode, prereq: plan.prereq, bundleRange: `${plan.prereq ? `^${plan.prereq} ` : ''}${targetSha}`, npmCi: drift.some(Boolean) ? 'would_trigger' : 'skipped', ...info })
  const dir = mkdtempSync(join(tmpRoot, 'kovo-sync-'))
  const bundle = join(dir, 'main.bundle')
  const remoteBundle = `/tmp/kovo-sync-${target.host}-${process.pid}-${Date.now()}.bundle`
  try {
    const git = (...a) => run('git', ['-C', repoRoot, ...a])
    if ((await git('update-ref', bundleRef, targetSha)).code !== 0) return done({ status: 'ERROR', error: 'bundle_failed', ...info })
    const bundleArgs = ['-C', repoRoot, 'bundle', 'create', '-q', bundle, ...(plan.prereq ? [`^${plan.prereq}`] : []), bundleRef]
    const bundleCmd = lowPriorityArgv('git', bundleArgs)
    const b = await run(bundleCmd.cmd, bundleCmd.args)
    await git('update-ref', '-d', bundleRef)
    if (b.code !== 0) return done({ status: 'ERROR', error: 'bundle_failed', ...info })
    const bundleBytes = statSync(bundle).size
    const s = await run(scpBin, ['-q', ...sshOpts(connectSec), '--', bundle, `${target.host}:${remoteBundle}`])
    if (s.code !== 0) return done({ status: 'ERROR', error: 'scp_failed', mode: plan.mode, bundleBytes, ...info })
    const script = buildApplyScript({ repoDir: target.repoDir, branch, remoteBundle, bundleRef, oldSha: remote.sha, targetSha, checkedOut: remote.checkedOut, drift, stamp: local })
    const a = await run(sshBin, [...sshOpts(connectSec), '--', target.host, script])
    if (a.code !== 0) return done({ status: 'ERROR', error: a.code === 5 ? 'remote_moved' : 'apply_failed', mode: plan.mode, bundleBytes, ...info })
    return done({ status: 'SYNCED', mode: plan.mode, bundleBytes, npmCi: /NPM=triggered/.test(a.stdout) ? 'triggered' : 'skipped', ...info })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Lock + coalescing loop around syncHost (dry-run skips the lock). */
export async function syncHostCoalesced(target, ctx) {
  if (ctx.dryRun) return syncHost(target, { ...ctx, targetSha: await resolveTarget(ctx) })
  let sha = ctx.sha
  let res = { host: target.host, repoDir: target.repoDir, status: 'COALESCED', ms: 0 }
  let rounds = 0
  for (;;) {
    const lock = acquireHostLock(target.host, { dir: ctx.lockDir, sha: sha ?? '', recordPending: rounds === 0 })
    if (!lock.acquired) return res
    try {
      for (; rounds < MAX_COALESCE_ROUNDS; ) {
        res = { ...(await syncHost(target, { ...ctx, targetSha: await resolveTarget({ ...ctx, sha }) })), rounds: ++rounds }
        const pending = takePending(lock.path)
        if (pending === undefined) break
        sha = pending || undefined
      }
    } finally {
      lock.release()
    }
    // A request that landed between the last pending check and release: re-take the lock once more.
    if (rounds >= MAX_COALESCE_ROUNDS || !existsSync(`${lock.path}.pending`)) return res
    sha = takePending(lock.path) || undefined
  }
}

export async function syncRemoteMain(opts, deps = {}) {
  const env = deps.env ?? process.env
  const run = deps.run ?? ((cmd, args, o) => defaultRun(cmd, args, { env, ...o }))
  const repoRoot = deps.repoRoot ?? env.KOVO_SYNC_REPO ?? resolve(fileURLToPath(new URL('..', import.meta.url)))
  const targets = resolveTargets(opts, { env, loadPool: deps.loadPool })
  const { branch, sha, dryRun, force } = opts
  const ctx = { branch, sha, dryRun, force, repoRoot, run, connectSec: DEFAULT_CONNECT_TIMEOUT_SEC, sshBin: env.KOVO_SSH_BIN || 'ssh' }
  Object.assign(ctx, { scpBin: env.KOVO_SCP_BIN || 'scp', tmpRoot: deps.tmpRoot ?? tmpdir(), lockDir: deps.lockDir ?? stateDir(env) })
  const results = await Promise.all(
    targets.map((t) =>
      syncHostCoalesced(t, ctx).catch((err) => ({ host: t.host, repoDir: t.repoDir, status: 'ERROR', error: String(err?.message ?? err).slice(0, 200) })),
    ),
  )
  const ok = results.every((r) => r.status !== 'ERROR')
  return { ok, branch: opts.branch, dryRun: opts.dryRun, results, exitCode: ok ? 0 : 1 }
}

/** Re-spawn detached without --async; output appended to <stateDir>/sync-remote.log. */
export function spawnAsync(argv, { env = process.env, spawnFn = spawn } = {}) {
  const dir = stateDir(env)
  mkdirSync(dir, { recursive: true })
  const logPath = join(dir, 'sync-remote.log')
  const fd = openSync(logPath, 'a')
  const child = spawnFn(process.execPath, [SCRIPT_PATH, ...argv.filter((a) => a !== '--async')], { detached: true, stdio: ['ignore', fd, fd], env })
  closeSync(fd)
  child.unref()
  return { status: 'SPAWNED', pid: child.pid, logPath }
}

async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`[sync-remote-main] ${err?.message ?? err}\n${USAGE}`)
    process.exitCode = USAGE_EXIT_CODE
    return
  }
  if (opts.help) return void process.stdout.write(USAGE)
  if (opts.async) {
    const r = spawnAsync(argv)
    process.stdout.write(opts.json ? `${JSON.stringify(r)}\n` : `[sync-remote-main] spawned pid=${r.pid} log=${r.logPath}\n`)
    return
  }
  const res = await syncRemoteMain(opts)
  if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
  else {
    process.stdout.write(`[sync-remote-main] ${new Date().toISOString()}\n`)
    for (const r of res.results) {
      const extra = [r.mode, r.bundleBytes !== undefined ? `${r.bundleBytes}B` : null, r.npmCi ? `npm=${r.npmCi}` : null, r.error].filter(Boolean).join(' ')
      process.stdout.write(`[sync-remote-main] ${r.host}: ${r.status}${extra ? ` (${extra})` : ''} ${r.ms ?? 0}ms\n`)
    }
  }
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[sync-remote-main] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
