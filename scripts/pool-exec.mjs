#!/usr/bin/env node
/**
 * pool-exec: transparent local/remote command executor backed by pool-daemon + pool-scheduler.
 *
 * Usage:
 *   node scripts/pool-exec.mjs --job <kind> [--repo <dir>] [--node auto|local|<host>]
 *     [--remote-repo <dir>] [--caller <name>] [--ttl-sec <n>] [--wait-sec <n>]
 *     [--no-dirty] [--no-daemon] [--ssh-timeout-ms <ms>] [--pull-artifact <remoteRel>:<localPath>]...
 *     [--oss-mirror <https-url>@<sha>] -- <command...>
 *
 * Acquires a compute lease from pool-daemon (falling back to direct pool-scheduler.mjs if the
 * daemon is unavailable). On `local`, executes directly. On a remote node (e.g. kovo-worker-1),
 * ships HEAD via secret-free git bundle + optional dirty working-tree patch via scp, executes
 * inside an isolated temp worktree under ~/guardian-lab/repo with symlinked node_modules,
 * streams stdout/stderr live, cleans up, releases the lease, and exits with the exact exit code.
 * `--pull-artifact` copies worktree files back (SQLite WAL checkpointed, SHA-256 verified before the remote temp
 * dir is removed; scripts/lib/pool-artifact-pull.mjs). `--oss-mirror` pre-hydrates a shared read-only source
 * mirror on the placed node and exports it as KOVO_OSS_MIRROR_DIR (scripts/lib/oss-mirror-cache.mjs).
 *
 * Also exports deterministic 2-box shard planning & fail-closed aggregation helpers used by
 * `scripts/run-fast-tests.sh --pool`.
 *
 * Zero dependencies.
 */

import { execFile, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  DEFAULT_JOB_KIND,
  DEFAULT_REMOTE_REPO_DIR,
  DEFAULT_SSH_TIMEOUT_MS,
  MIN_HEADROOM,
  PoolConfigError,
  REMOTE_PATH_PREFIX,
  REMOTE_UNREACHABLE_EXIT_CODE,
  SSH_KILL_GRACE_MS,
  USAGE_EXIT_CODE,
  WAIT_EXIT_CODE,
  buildRemotePreflightScript,
  computeHeadroom,
  loadPoolConfig,
  parseRemotePreflight,
  probePool,
  remotePathExpr,
  resolveProfile,
  selectNode,
  shellQuote,
  sshExec,
  validateRemoteRepoDir,
  validateSha,
} from './pool-scheduler.mjs'
import {
  DEFAULT_LEASE_TTL_SEC,
  acquireLease,
  getDaemonStatus,
  heartbeatLease,
  releaseLease,
} from './pool-daemon.mjs'
import { artifactExit, buildArtifactStageScript, parsePullArtifact, pullLocalArtifacts, pullRemoteArtifacts } from './lib/pool-artifact-pull.mjs'
import { MIRROR_ENV, buildMirrorHydrateScript, ensureMirror, mirrorDirExpr, parseMirrorSpec } from './lib/oss-mirror-cache.mjs'

const NODE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/
const SHELL_META_RE = /[\s|&;<>()$`\\"'\n*?[\]#~=%]/
const MAX_DIRTY_PATCH_BYTES = 25 * 1024 * 1024
const REMOTE_NODE_MODULES_MARKER = '__KOVO_REMOTE_NM__='

export const USAGE = `Usage:
  node scripts/pool-exec.mjs --job <kind> [--repo <dir>] [--node auto|local|<host>]
      [--remote-repo <dir>] [--caller <name>] [--ttl-sec <n>] [--wait-sec <n>]
      [--no-dirty] [--no-daemon] [--ssh-timeout-ms <ms>] [--pull-artifact <remoteRel>:<localPath>]...
      [--oss-mirror <https-url>@<sha>] -- <command...>

Runs <command...> transparently on the highest-headroom compute pool node via pool-daemon
(or pool-scheduler.mjs fallback), shipping HEAD + optional dirty diff patch over git bundle + scp.
--pull-artifact (repeatable): worktree-relative file copied back after the command (SQLite WAL checkpointed,
  SHA-256 verified, then the remote temp dir is removed); a failed pull turns a green command into exit 1.
--oss-mirror: hydrate $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> on the placed node (read-only, shared) and
  export it to the command as ${MIRROR_ENV}.
`

function execFilePromise(cmd, args, { cwd, env, timeoutMs, maxBuffer = 32 * 1024 * 1024 } = {}) {
  return new Promise((res) => {
    execFile(cmd, args, { cwd, env, encoding: 'utf8', timeout: timeoutMs, maxBuffer }, (err, stdout, stderr) => {
      if (!err) {
        res({ code: 0, stdout: stdout ?? '', stderr: stderr ?? '' })
        return
      }
      const code = typeof err.code === 'number' ? err.code : null
      res({ code, stdout: stdout ?? '', stderr: stderr ?? '', error: err.killed ? 'timeout' : String(err.code ?? err.message) })
    })
  })
}

function spawnStreaming(cmd, args, { cwd, env, stdout = process.stdout, stderr = process.stderr } = {}) {
  return new Promise((res) => {
    let child
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      res({ code: null, error: err?.code ?? 'spawn_failed' })
      return
    }
    child.stdout?.on('data', (chunk) => stdout?.write?.(chunk))
    child.stderr?.on('data', (chunk) => stderr?.write?.(chunk))
    child.on('error', (err) => res({ code: null, error: err?.code ?? 'spawn_failed' }))
    child.on('close', (code, sig) => {
      const exitCode = typeof code === 'number' ? code : 128 + (sig === 'SIGKILL' ? 9 : sig === 'SIGINT' ? 2 : 15)
      res({ code: exitCode, error: exitCode === 0 ? undefined : `exit_${exitCode}` })
    })
  })
}

/** Re-throw artifact / mirror spec errors as usage errors (exit 2). */
function specOrUsage(parse) {
  try {
    return parse()
  } catch (err) {
    if (err instanceof PoolConfigError) throw err
    throw new PoolConfigError(err?.message ?? String(err))
  }
}

export function parseCliArgs(argv) {
  const opts = {
    job: DEFAULT_JOB_KIND,
    repoDir: process.cwd(),
    remoteRepoDir: undefined,
    node: 'auto',
    caller: process.env.KOVO_POOL_CALLER || 'pool-exec',
    ttlSec: DEFAULT_LEASE_TTL_SEC,
    waitSec: 0,
    shipDirty: true,
    useDaemon: true,
    sshTimeoutMs: DEFAULT_SSH_TIMEOUT_MS,
    help: false,
    pullArtifacts: [],
    ossMirror: null,
    command: [],
  }
  let dashDash = -1
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--') {
      dashDash = i
      break
    }
  }
  const flagArgs = dashDash === -1 ? argv : argv.slice(0, dashDash)
  const cmdArgs = dashDash === -1 ? [] : argv.slice(dashDash + 1)

  for (let i = 0; i < flagArgs.length; i++) {
    const a = flagArgs[i]
    const eq = a.startsWith('--') ? a.indexOf('=') : -1
    const [flag, inline] = eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined]
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= flagArgs.length) throw new PoolConfigError(`${flag} requires a value`)
      return flagArgs[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (flag === '--job') opts.job = take()
    else if (flag === '--repo') opts.repoDir = resolve(take())
    else if (flag === '--remote-repo') opts.remoteRepoDir = validateRemoteRepoDir(take())
    else if (flag === '--node') opts.node = take()
    else if (flag === '--caller') opts.caller = take()
    else if (flag === '--no-dirty') opts.shipDirty = false
    else if (flag === '--no-daemon') opts.useDaemon = false
    else if (flag === '--pull-artifact') opts.pullArtifacts.push(specOrUsage(() => parsePullArtifact(take())))
    else if (flag === '--oss-mirror') opts.ossMirror = specOrUsage(() => parseMirrorSpec(take()))
    else if (flag === '--ttl-sec') {
      const n = Number(take())
      if (!Number.isFinite(n) || n < 1 || n > 3600) throw new PoolConfigError('--ttl-sec must be 1..3600')
      opts.ttlSec = Math.round(n)
    } else if (flag === '--wait-sec') {
      const n = Number(take())
      if (!Number.isFinite(n) || n < 0 || n > 3600) throw new PoolConfigError('--wait-sec must be 0..3600')
      opts.waitSec = n
    } else if (flag === '--ssh-timeout-ms') {
      const n = Number(take())
      if (!Number.isInteger(n) || n < 100 || n > 999999) throw new PoolConfigError('--ssh-timeout-ms must be 100..999999')
      opts.sshTimeoutMs = n
    } else {
      throw new PoolConfigError(`unknown option ${flag}`)
    }
  }

  if (opts.help) return opts
  resolveProfile(opts.job)
  if (opts.node !== 'auto' && opts.node !== 'local' && !NODE_NAME_RE.test(opts.node)) {
    throw new PoolConfigError(`invalid --node ${JSON.stringify(opts.node)}`)
  }
  opts.command = cmdArgs
  if (opts.command.length === 0) {
    throw new PoolConfigError('missing command after "--"')
  }
  return opts
}

/** Build the shell command string from command argv (single shell string or argv array). */
export function formatCommandForShell(commandArgs) {
  if (!Array.isArray(commandArgs) || commandArgs.length === 0) {
    throw new PoolConfigError('command must be non-empty')
  }
  if (commandArgs.length === 1 && SHELL_META_RE.test(commandArgs[0])) {
    return commandArgs[0]
  }
  return commandArgs.map(shellQuote).join(' ')
}

/**
 * Compute a binary-safe git patch capturing staged, unstaged, and untracked non-ignored changes
 * without touching the repository's real `.git/index`.
 */
export async function computeDirtyPatch(repoDir, localTmp, { env = process.env, execCmd = execFilePromise } = {}) {
  const tmpIndex = join(localTmp, 'tmp.idx')
  const gitEnv = { ...env, GIT_INDEX_FILE: tmpIndex }
  const readTree = await execCmd('git', ['-C', repoDir, 'read-tree', 'HEAD'], { env: gitEnv })
  if (readTree.code !== 0) {
    return { hasPatch: false, error: readTree.stderr || readTree.error }
  }
  const addRes = await execCmd(
    'git',
    ['-C', repoDir, 'add', '-A', '--', '.', ':!node_modules', ':!worker/node_modules'],
    { env: gitEnv },
  )
  if (addRes.code !== 0) {
    return { hasPatch: false, error: addRes.stderr || addRes.error }
  }
  const diffRes = await execCmd('git', ['-C', repoDir, 'diff', '--cached', '--binary', 'HEAD'], {
    env: gitEnv,
    maxBuffer: MAX_DIRTY_PATCH_BYTES + 1024 * 1024,
  })
  if (diffRes.code !== 0) {
    return { hasPatch: false, error: diffRes.stderr || diffRes.error }
  }
  if (!diffRes.stdout) {
    return { hasPatch: false, patchPath: null, bytes: 0 }
  }
  const bytes = Buffer.byteLength(diffRes.stdout, 'utf8')
  if (bytes > MAX_DIRTY_PATCH_BYTES) {
    return { hasPatch: false, error: `dirty_patch_too_large:${bytes}` }
  }
  const patchPath = join(localTmp, 'dirty.patch')
  writeFileSync(patchPath, diffRes.stdout, 'utf8')
  return { hasPatch: true, patchPath, bytes }
}

/** Build the remote POSIX sh script for executing a command in an isolated temp worktree. */
export function buildRemoteExecScript({
  remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
  remoteTmp,
  runId,
  sha,
  commandShell,
  hasBundle = false,
  hasDirtyPatch = false,
  poolEnv = {},
  artifacts = [],
  mirror = null,
} = {}) {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  if (!REMOTE_TMP_RE.test(remoteTmp)) throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof commandShell !== 'string' || !commandShell.trim()) {
    throw new PoolConfigError('remote command must be non-empty')
  }
  const transferRef = `refs/kovo-transfer/${runId}`
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    'WT="$REMOTE_TMP/wt"',
    `SHA=${shellQuote(validSha)}`,
    'cleanup() {',
    '  rc=$?',
    '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
    '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    // Staged artifacts outlive the worktree; pool-exec removes $REMOTE_TMP after verifying their SHA-256.
    `  ${artifacts.length ? ':' : 'rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true'}`,
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    lines.push(
      `git -C "$REMOTE_REPO" fetch --quiet --no-tags --force "$REMOTE_TMP/in.bundle" ${shellQuote(`+${transferRef}:${transferRef}`)}`,
    )
  }
  lines.push(
    'git -C "$REMOTE_REPO" worktree add --quiet --detach "$WT" "$SHA"',
    'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then ln -s "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
    'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ] && [ ! -L "$WT/worker/node_modules" ]; then ln -s "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
  )
  if (hasDirtyPatch) {
    lines.push('git -C "$WT" apply --binary --whitespace=nowarn "$REMOTE_TMP/dirty.patch"')
  }
  if (mirror) {
    lines.push(
      `${buildMirrorHydrateScript(mirror)} >&2 || { rc=$?; echo "[pool-exec] oss mirror hydrate failed (exit $rc)" >&2; exit "$rc"; }`,
      `export ${MIRROR_ENV}=${mirrorDirExpr(mirror)}`,
    )
  }
  lines.push(
    'export KOVO_REMOTE_TMP="$REMOTE_TMP"',
    ...envExports,
    'cd "$WT"',
    'set +e',
    `bash -c ${shellQuote(commandShell)}`,
    'cmd_rc=$?',
    ...buildArtifactStageScript(artifacts),
    'exit "$cmd_rc"',
  )
  return lines.join('\n')
}

async function runLocalCommand(commandArgs, { repoDir, env, poolEnv, stdout, stderr, streamCmd }) {
  const childEnv = { ...env, ...poolEnv }
  if (commandArgs.length === 1 && SHELL_META_RE.test(commandArgs[0])) {
    return streamCmd('bash', ['-c', commandArgs[0]], { cwd: repoDir, env: childEnv, stdout, stderr })
  }
  return streamCmd(commandArgs[0], commandArgs.slice(1), { cwd: repoDir, env: childEnv, stdout, stderr })
}

/** Local placement: optional mirror hydrate, the command, then verified artifact copies -> { exitCode, ... }. */
async function runLocalJob(commandArgs, { job, extraEnv, pullArtifacts, ossMirror, deps, ...io }) {
  const poolEnv = { ...extraEnv, KOVO_POOL_NODE: 'local', KOVO_POOL_REMOTE: '0', KOVO_POOL_JOB_KIND: job }
  if (ossMirror) {
    const m = await (deps.ensureMirror ?? ensureMirror)(ossMirror, { env: io.env })
    if (!m.ok) {
      io.stderr?.write?.(`[pool-exec] oss mirror hydrate failed: ${m.error}\n`)
      return { exitCode: 1, reason: 'oss_mirror_failed' }
    }
    poolEnv[MIRROR_ENV] = m.dir
  }
  const res = await runLocalCommand(commandArgs, { ...io, poolEnv })
  const pulled = pullArtifacts.length ? await pullLocalArtifacts(io.repoDir, pullArtifacts) : null
  const folded = artifactExit(typeof res.code === 'number' ? res.code : 1, pulled)
  return { exitCode: folded.exitCode, ...(pulled ? { artifacts: pulled } : {}), ...(folded.reason ? { reason: folded.reason } : {}) }
}

async function shipBundleIfNeeded({
  host,
  repoDir,
  sha,
  preflight,
  runId,
  localTmp,
  connectSec,
  sshTimeoutMs,
  sshBin,
  scpBin,
  execCmd,
  env,
}) {
  if (preflight.hasSha) return { hasBundle: false, bundleMode: 'none' }
  const transferRef = `refs/kovo-transfer/${runId}`
  const bundlePath = join(localTmp, 'in.bundle')
  let refCreated = false
  try {
    const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
    if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
    refCreated = true
    let prereq = null
    if (preflight.remoteHead && preflight.remoteHead !== sha) {
      const hasLocal = await execCmd('git', ['-C', repoDir, 'cat-file', '-e', `${preflight.remoteHead}^{commit}`], { env })
      if (hasLocal.code === 0) {
        const anc = await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', preflight.remoteHead, sha], { env })
        if (anc.code === 0) prereq = preflight.remoteHead
      }
    }
    const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
    if (prereq) bundleArgs.push(`^${prereq}`)
    bundleArgs.push(transferRef)
    const bRes = await execCmd('git', bundleArgs, { env })
    if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }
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
    return { hasBundle: true, bundleMode: prereq ? 'incremental' : 'full' }
  } finally {
    if (refCreated) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', transferRef], { env })
    }
  }
}

async function runRemoteCommand({
  host,
  nodeName,
  jobKind,
  repoDir,
  remoteRepoDir,
  commandArgs,
  shipDirty,
  extraFiles = [],
  extraEnv = {},
  artifacts = [],
  mirror = null,
  sshTimeoutMs,
  env,
  stdout,
  stderr,
  deps = {},
}) {
  const targetRepoDir = validateRemoteRepoDir(remoteRepoDir ?? env.KOVO_REMOTE_REPO_DIR ?? DEFAULT_REMOTE_REPO_DIR)
  const execCmd = deps.execFile ?? execFilePromise
  const streamCmd = deps.spawnStreaming ?? spawnStreaming
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))

  const rev = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', 'HEAD^{commit}'], { env })
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve HEAD commit in ${repoDir}`)
  }
  const headSha = validateSha(rev.stdout.trim(), 'sha')

  const preflightRes = await sshProbe(host, buildRemotePreflightScript({ remoteRepoDir: targetRepoDir, sha: headSha }), { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return { ok: false, exitCode: REMOTE_UNREACHABLE_EXIT_CODE, fallbackLocal: true, reason: 'ssh_unreachable', error: preflightRes.error }
  }
  if (preflight.noRepo) {
    return { ok: false, exitCode: REMOTE_UNREACHABLE_EXIT_CODE, fallbackLocal: true, reason: 'remote_repo_missing', error: `remote repo not found at ${targetRepoDir}` }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(tmpdir(), 'kovo-pool-exec-'))
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  try {
    const shipped = await shipBundleIfNeeded({
      host,
      repoDir,
      sha: headSha,
      preflight,
      runId,
      localTmp,
      connectSec,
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
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }

    let hasDirtyPatch = false
    if (shipDirty) {
      const dirty = await computeDirtyPatch(repoDir, localTmp, { env, execCmd })
      if (dirty.error) {
        return { ok: false, exitCode: 1, fallbackLocal: false, reason: 'dirty_patch_failed', error: dirty.error }
      }
      if (dirty.hasPatch && dirty.patchPath) {
        const scpPatch = await execCmd(
          scpBin,
          ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', dirty.patchPath, `${host}:${preflight.remoteTmp}/dirty.patch`],
          { env },
        )
        if (scpPatch.code !== 0) {
          await execCmd(
            sshBin,
            ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, `rm -rf ${shellQuote(preflight.remoteTmp)}`],
            { env, timeoutMs: sshTimeoutMs + SSH_KILL_GRACE_MS },
          )
          return { ok: false, exitCode: REMOTE_UNREACHABLE_EXIT_CODE, fallbackLocal: true, reason: 'scp_failed', error: scpPatch.stderr || scpPatch.error }
        }
        hasDirtyPatch = true
      }
    }

    for (const ef of extraFiles) {
      const scpExtra = await execCmd(
        scpBin,
        ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', ef.localPath, `${host}:${preflight.remoteTmp}/${ef.remoteName}`],
        { env },
      )
      if (scpExtra.code !== 0) {
        await execCmd(
          sshBin,
          ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, `rm -rf ${shellQuote(preflight.remoteTmp)}`],
          { env, timeoutMs: sshTimeoutMs + SSH_KILL_GRACE_MS },
        )
        return { ok: false, exitCode: REMOTE_UNREACHABLE_EXIT_CODE, fallbackLocal: true, reason: 'scp_failed', error: scpExtra.stderr || scpExtra.error }
      }
    }

    const commandShell = formatCommandForShell(commandArgs)
    const poolEnv = {
      ...extraEnv,
      KOVO_POOL_NODE: nodeName ?? host,
      KOVO_POOL_HOST: host,
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: jobKind,
    }
    const script = buildRemoteExecScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      sha: headSha,
      commandShell,
      hasBundle: shipped.hasBundle,
      hasDirtyPatch,
      poolEnv,
      artifacts,
      mirror,
    })
    const runRes = await streamCmd(
      sshBin,
      ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', host, script],
      { env, stdout, stderr },
    )
    const pullDeps = { sshProbe, execCmd, scpBin, sshTimeoutMs, env }
    const pulled = artifacts.length
      ? await pullRemoteArtifacts({ host, remoteTmp: preflight.remoteTmp, artifacts, connectSec }, pullDeps)
      : null
    const folded = artifactExit(typeof runRes.code === 'number' ? runRes.code : 1, pulled)
    const exitCode = folded.exitCode
    return {
      ...(pulled ? { artifacts: pulled } : {}),
      ...(folded.reason ? { reason: folded.reason } : {}),
      ok: exitCode === 0,
      exitCode,
      node: nodeName ?? host,
      host,
      remote: true,
      sha: headSha,
      bundleMode: shipped.bundleMode,
      dirtyPatch: hasDirtyPatch,
      fallbackLocal: false,
      ...(exitCode === 0 ? {} : { error: runRes.error }),
    }
  } finally {
    rmSync(localTmp, { recursive: true, force: true })
  }
}

/**
 * Execute a command transparently on the compute pool with cross-room leasing, heartbeats,
 * optional dirty-patch shipping, clean remote teardown, and exact exit-code propagation.
 */
export async function runPoolExec({
  job = DEFAULT_JOB_KIND,
  repoDir = process.cwd(),
  remoteRepoDir,
  node = 'auto',
  caller = 'pool-exec',
  ttlSec = DEFAULT_LEASE_TTL_SEC,
  waitSec = 0,
  shipDirty = true,
  useDaemon = true,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  extraFiles = [],
  extraEnv = {},
  pullArtifacts = [],
  ossMirror = null,
  daemonHost,
  daemonPort,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}, commandArgs = []) {
  resolveProfile(job)
  if (!Array.isArray(commandArgs) || commandArgs.length === 0) {
    throw new PoolConfigError('runPoolExec requires a non-empty command array')
  }
  const streamCmd = deps.spawnStreaming ?? spawnStreaming
  const acquireFn = deps.acquireLease ?? acquireLease
  const releaseFn = deps.releaseLease ?? releaseLease
  const heartbeatFn = deps.heartbeatLease ?? heartbeatLease

  const isCi = env?.CI === 'true' || env?.CI === '1'
  const effectiveNodeReq = node === 'auto' && isCi ? 'local' : node
  const leaseOpts = {
    caller,
    jobKind: job,
    ttlSec,
    node: effectiveNodeReq === 'auto' ? undefined : effectiveNodeReq,
    host: daemonHost,
    port: daemonPort,
    env,
    autoStart: useDaemon && !isCi,
    sshTimeoutMs,
    fallbackProbe: deps.probePool,
  }

  let lease = null
  const deadline = Date.now() + Math.max(0, waitSec) * 1000
  for (;;) {
    if (useDaemon || deps.acquireLease) {
      lease = await acquireFn(leaseOpts)
    } else {
      const nodes = loadPoolConfig({ env })
      const state = deps.probePool ? await deps.probePool(nodes) : await probePool({ nodes, sshTimeoutMs })
      const filtered = effectiveNodeReq === 'auto'
        ? state.nodes
        : state.nodes.filter((n) => n.name === effectiveNodeReq || n.host === effectiveNodeReq)
      const decision = selectNode({ nodes: filtered }, job)
      lease = decision.action === 'place'
        ? {
            ok: true,
            action: 'place',
            leaseId: null,
            fallback: true,
            node: decision.node,
            local: Boolean(decision.local),
            ...(decision.host ? { host: decision.host } : {}),
            effectiveFreeRatio: decision.effectiveFreeRatio,
            headroom: decision.headroom,
          }
        : {
            ok: false,
            action: 'wait',
            leaseId: null,
            fallback: true,
            reason: decision.reason,
            bestHeadroom: decision.bestHeadroom,
            bestNode: decision.bestNode,
            rejected: decision.rejected,
          }
    }
    if (lease?.ok) break
    if (Date.now() >= deadline) {
      return {
        ok: false,
        exitCode: WAIT_EXIT_CODE,
        action: 'wait',
        reason: lease?.reason ?? 'pool_saturated',
        bestNode: lease?.bestNode ?? null,
        bestHeadroom: lease?.bestHeadroom ?? null,
      }
    }
    await new Promise((r) => setTimeout(r, Math.min(1000, Math.max(50, deadline - Date.now()))))
  }

  let hbTimer = null
  if (lease.leaseId && ttlSec >= 6) {
    const intervalMs = Math.max(2000, Math.floor((ttlSec * 1000) / 3))
    hbTimer = setInterval(() => {
      heartbeatFn(lease.leaseId, { ttlSec, host: daemonHost, port: daemonPort, env }).catch(() => {
        // Best-effort lease heartbeat; lease will renew on next tick or expire naturally.
      })
    }, intervalMs)
    hbTimer.unref?.()
  }

  const localJob = { job, extraEnv, pullArtifacts, ossMirror, deps, repoDir, env, stdout, stderr, streamCmd }
  try {
    if (lease.local || lease.node === 'local') {
      const res = await runLocalJob(commandArgs, localJob)
      return {
        ...res,
        ok: res.exitCode === 0,
        node: 'local',
        remote: false,
        leaseId: lease.leaseId ?? null,
        fallback: Boolean(lease.fallback),
      }
    }

    const remoteRes = await runRemoteCommand({
      host: lease.host ?? lease.node,
      nodeName: lease.node,
      jobKind: job,
      repoDir,
      remoteRepoDir,
      commandArgs,
      shipDirty,
      extraFiles,
      extraEnv,
      artifacts: pullArtifacts,
      mirror: ossMirror,
      sshTimeoutMs,
      env,
      stdout,
      stderr,
      deps,
    })

    if (!remoteRes.ok && remoteRes.fallbackLocal && node === 'auto') {
      stderr?.write?.(`[pool-exec] remote ${lease.node} unreachable (${remoteRes.reason}); falling back to local\n`)
      const res = await runLocalJob(commandArgs, localJob)
      return {
        ...res,
        ok: res.exitCode === 0,
        node: 'local',
        remote: false,
        fallbackLocal: true,
        leaseId: lease.leaseId ?? null,
      }
    }

    return { ...remoteRes, leaseId: lease.leaseId ?? null }
  } finally {
    if (hbTimer) clearInterval(hbTimer)
    if (lease?.leaseId) {
      await releaseFn(lease.leaseId, { host: daemonHost, port: daemonPort, env }).catch(() => {
        // Best-effort lease release; daemon TTL auto-expires if unreachable.
      })
    }
  }
}

// ---------------------------------------------------------------------------------------------
// 2-Box Sharded Fast-Tests helpers (used by scripts/run-fast-tests.sh --pool)
// ---------------------------------------------------------------------------------------------

function headroomWeight(h) {
  if (typeof h === 'number') return Math.max(0.05, h)
  const ratio = Number(h?.effectiveFreeRatio ?? 0)
  const cores = Math.max(1, Number(h?.usableCores ?? 1))
  return Math.max(0.05, ratio * cores)
}

/**
 * Proportionally split test files across `local` and `remote` by live headroom using
 * weighted LPT (longest-processing-time-first) so both boxes finish concurrently.
 */
export function planPoolShards(
  files,
  { localHeadroom, remoteHeadroom, expectedMs = () => 1, minRemoteShare = 0.5, maxRemoteShare = 0.85 } = {},
) {
  const list = [...files]
  if (list.length < 2) {
    return {
      localFiles: list,
      remoteFiles: [],
      localShare: 1,
      remoteShare: 0,
      localExpectedMs: list.reduce((n, f) => n + Math.max(1, Number(expectedMs(f)) || 1), 0),
      remoteExpectedMs: 0,
    }
  }
  const wLocal = headroomWeight(localHeadroom)
  const wRemote = headroomWeight(remoteHeadroom)
  const rawRemoteShare = wRemote / (wLocal + wRemote)
  const remoteShare = Math.round(Math.min(maxRemoteShare, Math.max(minRemoteShare, rawRemoteShare)) * 1000) / 1000
  const localShare = Math.round((1 - remoteShare) * 1000) / 1000

  const weighted = list
    .map((file) => ({ file, ms: Math.max(1, Number(expectedMs(file)) || 1) }))
    .sort((a, b) => b.ms - a.ms || a.file.localeCompare(b.file))

  const localFiles = []
  const remoteFiles = []
  let localLoad = 0
  let remoteLoad = 0

  for (const item of weighted) {
    const localFinish = (localLoad + item.ms) / localShare
    const remoteFinish = (remoteLoad + item.ms) / remoteShare
    if (remoteFinish <= localFinish) {
      remoteFiles.push(item.file)
      remoteLoad += item.ms
    } else {
      localFiles.push(item.file)
      localLoad += item.ms
    }
  }

  // Ensure both boxes get at least 1 file when splitting >= 2 files.
  if (localFiles.length === 0 && remoteFiles.length > 1) {
    localFiles.push(remoteFiles.pop())
  } else if (remoteFiles.length === 0 && localFiles.length > 1) {
    remoteFiles.push(localFiles.pop())
  }

  return {
    localFiles,
    remoteFiles,
    localShare,
    remoteShare,
    localExpectedMs: localLoad,
    remoteExpectedMs: remoteLoad,
  }
}

/** Check via SSH whether the remote repo checkout and its `node_modules` exist. */
export async function probeRemoteNodeModules(
  host,
  { remoteRepoDir = DEFAULT_REMOTE_REPO_DIR, sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, env = process.env, deps = {} } = {},
) {
  const validDir = validateRemoteRepoDir(remoteRepoDir)
  const repoExpr = remotePathExpr(validDir)
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const sshProbe = deps.sshExec ?? ((h, script, o) => sshExec(h, script, { ...o, sshBin }))
  const script = `R=${repoExpr}; if { [ -d "$R/.git" ] || [ -f "$R/.git" ]; } && [ -e "$R/node_modules" ]; then echo ${shellQuote(`${REMOTE_NODE_MODULES_MARKER}READY`)}; else echo ${shellQuote(`${REMOTE_NODE_MODULES_MARKER}MISSING`)}; fi`
  const res = await sshProbe(host, script, { sshTimeoutMs })
  if (res.code !== 0) return { ready: false, reason: res.error ?? 'ssh_failed' }
  const ready = String(res.stdout ?? '').includes(`${REMOTE_NODE_MODULES_MARKER}READY`)
  return { ready, reason: ready ? 'ready' : 'remote_node_modules_missing' }
}

/**
 * Decide whether 2-box pool sharding should activate for `run-fast-tests.sh --pool`.
 * Cleanly falls back to local when CI=true, remote offline, remote headroom <= local,
 * or remote `node_modules` unavailable.
 */
export async function selectFastTestsPoolTarget({
  env = process.env,
  remoteRepoDir,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  daemonHost,
  daemonPort,
  deps = {},
} = {}) {
  if (env?.CI === 'true' || env?.CI === '1') {
    return { usePool: false, reason: 'ci_disabled' }
  }
  const targetRepoDir = validateRemoteRepoDir(remoteRepoDir ?? env?.KOVO_REMOTE_REPO_DIR ?? DEFAULT_REMOTE_REPO_DIR)

  let nodesWithHeadroom = null
  if (deps.getDaemonStatus !== null) {
    const status = deps.getDaemonStatus
      ? await deps.getDaemonStatus()
      : await getDaemonStatus({ host: daemonHost, port: daemonPort, env, timeoutMs: 2500 }).catch(() => null)
    if (status?.nodes?.length) {
      nodesWithHeadroom = status.nodes
    }
  }
  if (!nodesWithHeadroom) {
    const poolNodes = deps.loadPoolConfig ? deps.loadPoolConfig() : loadPoolConfig({ env })
    const probed = deps.probePool
      ? await deps.probePool(poolNodes)
      : await probePool({ nodes: poolNodes, sshTimeoutMs, deps: deps.probeDeps })
    nodesWithHeadroom = probed.nodes.map((n) => (n.online ? { ...n, headroom: computeHeadroom(n) } : n))
  }

  const localNode = nodesWithHeadroom.find((n) => n.local || n.name === 'local')
  const onlineRemotes = nodesWithHeadroom
    .filter((n) => !n.local && n.name !== 'local' && n.online && n.headroom)
    .sort((a, b) => b.headroom.effectiveFreeRatio - a.headroom.effectiveFreeRatio)
  const remoteNode = onlineRemotes[0]

  if (!localNode?.online || !localNode.headroom) {
    return { usePool: false, reason: 'local_probe_missing' }
  }
  if (!remoteNode) {
    return { usePool: false, reason: 'no_online_remote' }
  }
  if (remoteNode.headroom.effectiveFreeRatio < MIN_HEADROOM) {
    return { usePool: false, reason: 'remote_saturated', remoteHeadroom: remoteNode.headroom }
  }
  if (remoteNode.headroom.effectiveFreeRatio <= localNode.headroom.effectiveFreeRatio) {
    return {
      usePool: false,
      reason: 'local_has_higher_or_equal_headroom',
      localHeadroom: localNode.headroom,
      remoteHeadroom: remoteNode.headroom,
    }
  }

  const nm = await probeRemoteNodeModules(remoteNode.host ?? remoteNode.name, {
    remoteRepoDir: targetRepoDir,
    sshTimeoutMs,
    env,
    deps,
  })
  if (!nm.ready) {
    return { usePool: false, reason: nm.reason, remoteNode: remoteNode.name }
  }

  return {
    usePool: true,
    localNode,
    remoteNode,
    localHeadroom: localNode.headroom,
    remoteHeadroom: remoteNode.headroom,
    remoteRepoDir: targetRepoDir,
  }
}

/**
 * Parse a shard's JSON stdout cleanly (tolerant of any leading non-JSON lines).
 */
export function parseShardJsonOutput(rawStdout) {
  const text = String(rawStdout ?? '').trim()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    // Try extracting the trailing top-level JSON object if stdout had a banner line.
    const idx = text.indexOf('{')
    if (idx < 0) return null
    try {
      return JSON.parse(text.slice(idx))
    } catch {
      return null
    }
  }
}

/**
 * Aggregate local + remote shard execution results fail-closed.
 * Any non-zero exit code, unparseable report, failing file, stale quarantine entry,
 * ledger drift, or missing expected file forces `ok: false`.
 */
export function aggregateFastTestShards(localShard, remoteShard, { expectedFiles = [], meta = {} } = {}) {
  const shards = [
    { label: 'local', node: meta.localNode ?? 'local', ...localShard },
    { label: 'remote', node: meta.remoteNode ?? 'kovo-worker-1', ...remoteShard },
  ]
  const shardErrors = []
  const failedFiles = []
  const staleEntries = []
  const ledgerDrift = []
  const flakyQuarantined = []
  const files = []
  let passedFilesCount = 0
  let totalTests = 0
  let totalPass = 0
  let totalFail = 0
  let totalQuarantinedFail = 0
  let totalSkip = 0

  for (const s of shards) {
    const report = s.report ?? parseShardJsonOutput(s.stdout)
    if (!report || typeof report !== 'object') {
      shardErrors.push(`${s.label}(${s.node}): missing or unparseable JSON report (exit=${s.exitCode})`)
      continue
    }
    if (s.exitCode !== 0 && report.ok !== false) {
      shardErrors.push(`${s.label}(${s.node}): exited with code ${s.exitCode}`)
    }
    passedFilesCount += Number(report.passedFiles ?? 0)
    totalTests += Number(report.totalTests ?? 0)
    totalPass += Number(report.totalPass ?? 0)
    totalFail += Number(report.totalFail ?? 0)
    totalQuarantinedFail += Number(report.totalQuarantinedFail ?? 0)
    totalSkip += Number(report.totalSkip ?? 0)
    if (Array.isArray(report.failedFiles)) {
      for (const ff of report.failedFiles) failedFiles.push({ ...ff, shard: s.label, node: s.node })
    }
    if (Array.isArray(report.staleEntries)) staleEntries.push(...report.staleEntries)
    if (Array.isArray(report.ledgerDrift)) {
      for (const d of report.ledgerDrift) ledgerDrift.push(`[${s.label}] ${d}`)
    }
    if (Array.isArray(report.flakyQuarantined)) flakyQuarantined.push(...report.flakyQuarantined)
    if (Array.isArray(report.files)) {
      for (const f of report.files) files.push({ ...f, shard: s.label, node: s.node })
    }
    if (report.ok !== true && (!Array.isArray(report.failedFiles) || report.failedFiles.length === 0) && (!Array.isArray(report.staleEntries) || report.staleEntries.length === 0) && (!Array.isArray(report.ledgerDrift) || report.ledgerDrift.length === 0)) {
      shardErrors.push(`${s.label}(${s.node}): reported ok=false without item details`)
    }
  }

  const seenFiles = new Set(files.map((f) => f.file))
  const missingFiles = expectedFiles.filter((f) => !seenFiles.has(f))
  if (missingFiles.length > 0) {
    shardErrors.push(`missing ${missingFiles.length} expected test file(s): ${missingFiles.slice(0, 5).join(', ')}`)
  }

  failedFiles.sort((a, b) => String(a.file).localeCompare(String(b.file)))
  files.sort((a, b) => String(a.file).localeCompare(String(b.file)))
  staleEntries.sort((a, b) => `${a.file}\0${a.testName}`.localeCompare(`${b.file}\0${b.testName}`))

  const ok =
    shards.every((s) => s.exitCode === 0) &&
    shardErrors.length === 0 &&
    failedFiles.length === 0 &&
    staleEntries.length === 0 &&
    ledgerDrift.length === 0

  return {
    ok,
    passedFiles: passedFilesCount,
    failedFiles,
    staleEntries,
    ledgerDrift,
    flakyQuarantined,
    shardErrors,
    missingFiles,
    totalTests,
    totalPass,
    totalFail,
    totalQuarantinedFail,
    totalSkip,
    files,
    pool: {
      enabled: true,
      ...meta,
      localExitCode: localShard.exitCode,
      remoteExitCode: remoteShard.exitCode,
    },
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

async function main() {
  let opts
  try {
    opts = parseCliArgs(process.argv.slice(2))
  } catch (err) {
    if (err instanceof PoolConfigError) {
      process.stderr.write(`[pool-exec] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return
  }
  const res = await runPoolExec(
    {
      job: opts.job,
      repoDir: opts.repoDir,
      remoteRepoDir: opts.remoteRepoDir,
      node: opts.node,
      caller: opts.caller,
      ttlSec: opts.ttlSec,
      waitSec: opts.waitSec,
      shipDirty: opts.shipDirty,
      useDaemon: opts.useDaemon,
      sshTimeoutMs: opts.sshTimeoutMs,
      pullArtifacts: opts.pullArtifacts,
      ossMirror: opts.ossMirror,
    },
    opts.command,
  )
  if (res.action === 'wait') {
    process.stderr.write(
      `[pool-exec] pool saturated (${res.reason}${res.bestNode ? `, best=${res.bestNode}` : ''}); retry later or pass --wait-sec\n`,
    )
  }
  for (const a of res.artifacts ?? []) process.stderr.write(`[pool-exec] artifact ${a.remoteRel} -> ${a.localPath}: ${a.status}\n`)
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-exec] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
