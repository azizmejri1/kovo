/**
 * pool-artifact-pull: bring job artifacts (e.g. a run's `kovo.sqlite`) back from a pool node, intact.
 *
 * `pool-exec.mjs --pull-artifact <remoteRel>:<localPath>` (repeatable). `<remoteRel>` is relative to the job's
 * worktree. Per artifact, right after the command exits (pass or fail: diagnostic state is never discarded):
 *   1. SQLite files (by header magic) get a mandatory `PRAGMA wal_checkpoint(TRUNCATE)` so the main file alone is
 *      complete (a busy checkpoint fails the artifact closed instead of shipping a torn database);
 *   2. the file is staged (remote: `$REMOTE_TMP/artifacts/<i>`, which outlives the worktree) and its SHA-256
 *      recorded in a manifest;
 *   3. it is copied to `<localPath>.kovo-pull-<pid>`, re-hashed locally, and renamed into place only on a match;
 *   4. only then is the remote `$REMOTE_TMP` removed (always, in `finally`).
 * Local placements run the same checkpoint + hash + verified copy in-process.
 */

import { createHash } from 'node:crypto'
import {
  copyFileSync,
  createReadStream,
  existsSync,
  mkdirSync,
  openSync,
  readSync,
  closeSync,
  renameSync,
  rmSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'

export const ARTIFACT_DIR = 'artifacts'
export const ARTIFACT_MANIFEST = 'manifest'
const SQLITE_MAGIC = 'SQLite format 3'
const REL_RE = /^[A-Za-z0-9._@+-][A-Za-z0-9._/@+-]{0,255}$/
/** Inline checkpoint program (node:sqlite, no deps): exit 3 when the checkpoint is blocked by a live reader/writer. */
const CHECKPOINT_JS =
  "const{DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);" +
  "const r=d.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();d.close();process.exit(r&&r.busy?3:0)"

export class ArtifactSpecError extends Error {}

const q = v => `'${String(v).replace(/'/g, "'\\''")}'`

/** Parse `<remoteRel>:<localPath>` (split at the first `:`) -> { remoteRel, localPath }. */
export function parsePullArtifact(spec, { cwd = process.cwd() } = {}) {
  const text = String(spec ?? '')
  const i = text.indexOf(':')
  const remoteRel = i > 0 ? text.slice(0, i) : ''
  const local = i > 0 ? text.slice(i + 1) : ''
  if (!REL_RE.test(remoteRel) || remoteRel.split('/').some(seg => seg === '..' || seg === '')) {
    throw new ArtifactSpecError(
      `--pull-artifact needs <worktree-relative path>:<local path> (got ${JSON.stringify(text)})`,
    )
  }
  if (!local.trim()) throw new ArtifactSpecError(`--pull-artifact ${remoteRel}: missing local path`)
  return { remoteRel, localPath: resolve(cwd, local) }
}

/**
 * Remote sh lines (run inside the job script after the command, cwd-independent) staging every artifact from
 * "$WT" into "$REMOTE_TMP/artifacts" with a `<i> ok <sha256>` | `<i> <failure>` manifest line each.
 */
export function buildArtifactStageScript(artifacts) {
  if (!artifacts?.length) return []
  const lines = [
    `A="$REMOTE_TMP/${ARTIFACT_DIR}"; M="$A/${ARTIFACT_MANIFEST}"; mkdir -p "$A"; : > "$M"`,
    'kovo_stage() {',
    '  if [ ! -f "$WT/$2" ]; then echo "$1 missing" >> "$M"; return 0; fi',
    `  if [ "$(head -c ${SQLITE_MAGIC.length} "$WT/$2" 2>/dev/null)" = ${q(SQLITE_MAGIC)} ]; then`,
    `    node -e ${q(CHECKPOINT_JS)} "$WT/$2" || { echo "$1 checkpoint_failed" >> "$M"; return 0; }`,
    '  fi',
    '  cp "$WT/$2" "$A/$1" || { echo "$1 copy_failed" >> "$M"; return 0; }',
    '  echo "$1 ok $(sha256sum "$A/$1" | cut -d" " -f1)" >> "$M"',
    '}',
  ]
  artifacts.forEach((a, i) => lines.push(`kovo_stage ${i} ${q(a.remoteRel)}`))
  return lines
}

/** Parse the remote manifest -> Map<index, { status, sha256 }>. */
export function parseArtifactManifest(text) {
  const out = new Map()
  for (const line of String(text ?? '').split('\n')) {
    const [i, status, sha] = line.trim().split(/\s+/)
    if (!/^\d+$/.test(i ?? '') || !status) continue
    out.set(Number(i), {
      status,
      sha256: status === 'ok' && /^[0-9a-f]{64}$/.test(sha ?? '') ? sha : null,
    })
  }
  return out
}

export function sha256File(path) {
  return new Promise((done, fail) => {
    const h = createHash('sha256')
    createReadStream(path)
      .on('data', c => h.update(c))
      .on('error', fail)
      .on('end', () => done(h.digest('hex')))
  })
}

function isSqlite(path) {
  const fd = openSync(path, 'r')
  try {
    const buf = Buffer.alloc(SQLITE_MAGIC.length)
    return (
      readSync(fd, buf, 0, buf.length, 0) === buf.length && buf.toString('latin1') === SQLITE_MAGIC
    )
  } finally {
    closeSync(fd)
  }
}

/** In-process `PRAGMA wal_checkpoint(TRUNCATE)`; throws when blocked (busy) so the artifact fails closed. */
export async function checkpointSqlite(path) {
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(path)
  try {
    const r = db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get()
    if (r?.busy) throw new Error('wal_checkpoint_busy')
  } finally {
    db.close()
  }
}

/** Move a verified temp copy into place; a hash mismatch deletes it and fails the artifact. */
async function verifyAndPlace(tmp, localPath, expectedSha) {
  const got = await sha256File(tmp)
  if (got !== expectedSha) {
    rmSync(tmp, { force: true })
    return { status: 'sha_mismatch', sha256: got }
  }
  renameSync(tmp, localPath)
  return { status: 'ok', sha256: got }
}

/** Local placement: checkpoint + hash + verified copy of `<repoDir>/<remoteRel>` for every artifact. */
export async function pullLocalArtifacts(repoDir, artifacts) {
  const out = []
  for (const a of artifacts) {
    const src = join(repoDir, a.remoteRel)
    const row = { remoteRel: a.remoteRel, localPath: a.localPath }
    if (!existsSync(src)) {
      out.push({ ...row, status: 'missing', sha256: null })
      continue
    }
    try {
      if (isSqlite(src)) await checkpointSqlite(src)
      const expected = await sha256File(src)
      mkdirSync(dirname(a.localPath), { recursive: true })
      const tmp = `${a.localPath}.kovo-pull-${process.pid}`
      copyFileSync(src, tmp)
      out.push({ ...row, ...(await verifyAndPlace(tmp, a.localPath, expected)) })
    } catch (err) {
      out.push({
        ...row,
        status: err?.message === 'wal_checkpoint_busy' ? 'checkpoint_failed' : 'copy_failed',
        sha256: null,
      })
    }
  }
  return out
}

/**
 * Remote placement: read the staged manifest, scp each staged artifact, verify SHA-256, then ALWAYS remove the
 * remote `$REMOTE_TMP`. deps: { sshProbe(host, script, o), execCmd(cmd, args, o), scpBin, sshTimeoutMs, env }.
 */
export async function pullRemoteArtifacts({ host, remoteTmp, artifacts, connectSec }, deps) {
  const { sshProbe, execCmd, scpBin, sshTimeoutMs, env } = deps
  const out = []
  try {
    const man = await sshProbe(
      host,
      `cat ${q(`${remoteTmp}/${ARTIFACT_DIR}/${ARTIFACT_MANIFEST}`)}`,
      { sshTimeoutMs },
    )
    const manifest = man.code === 0 ? parseArtifactManifest(man.stdout) : new Map()
    for (const [i, a] of artifacts.entries()) {
      const row = { remoteRel: a.remoteRel, localPath: a.localPath }
      const m = manifest.get(i)
      if (!m?.sha256) {
        out.push({ ...row, status: m?.status ?? 'manifest_missing', sha256: null })
        continue
      }
      mkdirSync(dirname(a.localPath), { recursive: true })
      const tmp = `${a.localPath}.kovo-pull-${process.pid}`
      const src = `${host}:${remoteTmp}/${ARTIFACT_DIR}/${i}`
      const scp = await execCmd(
        scpBin,
        ['-q', '-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes', '--', src, tmp],
        { env },
      )
      if (scp.code !== 0) {
        rmSync(tmp, { force: true })
        out.push({ ...row, status: 'scp_failed', sha256: null })
        continue
      }
      out.push({ ...row, ...(await verifyAndPlace(tmp, a.localPath, m.sha256)) })
    }
  } finally {
    await sshProbe(host, `rm -rf ${q(remoteTmp)}`, { sshTimeoutMs })
  }
  return out
}

/** Fold artifact results into a job exit: a green command with any failed artifact exits 1 (fail closed). */
export function artifactExit(exitCode, results) {
  const failed = (results ?? []).filter(r => r.status !== 'ok')
  if (exitCode !== 0 || failed.length === 0) return { exitCode, failed }
  return { exitCode: 1, failed, reason: 'artifact_pull_failed' }
}
