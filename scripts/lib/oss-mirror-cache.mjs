/**
 * oss-mirror-cache: content-addressed, lock-protected, read-only OSS source mirrors shared by every job on a node.
 *
 *   $HOME/.cache/kovo/oss-mirrors/<slug>/<sha>      read-only checkout of exactly <sha> (`chmod -R a-w`)
 *   $HOME/.cache/kovo/oss-mirrors/<slug>/<sha>.ok   completion marker (written after the atomic rename)
 *   $HOME/.cache/kovo/oss-mirrors/<slug>/.lock      flock: one hydrator per repo; readers of a complete sha never wait
 *
 * ONE POSIX sh hydrate script (`buildMirrorHydrateScript`) is the only hydration path: pool-exec runs it inside the
 * remote job script (`--oss-mirror <url>@<sha>`, exported to the command as `KOVO_OSS_MIRROR_DIR`) and `ensureMirror`
 * runs the same script locally. Hydration fetches only `<sha>` (depth 1) into a temp dir, verifies HEAD == <sha>,
 * makes it read-only, then renames it into place, so a crash never leaves a half-written mirror behind a marker.
 * Only `https://` URLs and full 40-hex shas are accepted (content addressing needs the full object id).
 *
 * `resolveTargetMirror` validates a local mirror dir for `kovo-dispatch.mjs --target-mirror` (read-only audits).
 */

import { spawn } from 'node:child_process'
import { existsSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'

export const MIRROR_ROOT_REL = '.cache/kovo/oss-mirrors'
export const MIRROR_MARKER = '__KOVO_OSS_MIRROR__='
export const MIRROR_ENV = 'KOVO_OSS_MIRROR_DIR'
/** flock wait for a concurrent hydrator of the same repo, and the local hydrate wall clock (finite DoS bounds). */
export const MIRROR_LOCK_WAIT_SEC = 900
export const MIRROR_HYDRATE_TIMEOUT_MS = 20 * 60_000
/** Exit code when the repo lock stays held past MIRROR_LOCK_WAIT_SEC (EX_TEMPFAIL: retry later). */
export const MIRROR_LOCK_EXIT_CODE = 75

const URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?\/[A-Za-z0-9._~/-]+$/
const SHA40_RE = /^[0-9a-f]{40}$/
const SLUG_UNSAFE_RE = /[^a-z0-9._-]+/g

export class MirrorSpecError extends Error {}

const q = v => `'${String(v).replace(/'/g, "'\\''")}'`

/** `owner-repo` style slug from an https clone URL (lowercase, [a-z0-9._-], max 80 chars). */
export function mirrorSlug(url) {
  const parts = new URL(url).pathname
    .replace(/\.git$/, '')
    .split('/')
    .filter(Boolean)
  const slug = parts
    .slice(-2)
    .join('-')
    .toLowerCase()
    .replace(SLUG_UNSAFE_RE, '-')
    .replace(/^[-.]+/, '')
    .slice(0, 80)
  if (!slug) throw new MirrorSpecError(`cannot derive a mirror slug from ${JSON.stringify(url)}`)
  return slug
}

/** Parse `<https-url>@<40-hex-sha>` -> { url, sha, slug }. */
export function parseMirrorSpec(spec) {
  const text = String(spec ?? '').trim()
  const at = text.lastIndexOf('@')
  const url = at > 0 ? text.slice(0, at) : ''
  const sha = at > 0 ? text.slice(at + 1).toLowerCase() : ''
  if (!URL_RE.test(url) || url.split('/').includes('..')) {
    throw new MirrorSpecError(`--oss-mirror needs <https-url>@<sha> (got ${JSON.stringify(text)})`)
  }
  if (!SHA40_RE.test(sha))
    throw new MirrorSpecError(
      `--oss-mirror sha must be a full 40-hex commit id (got ${JSON.stringify(sha)})`,
    )
  return { url, sha, slug: mirrorSlug(url) }
}

export function mirrorRoot(env = process.env) {
  return join(env.HOME || homedir(), MIRROR_ROOT_REL)
}

/** Shell expression (on the executing node) for a mirror's directory. */
export function mirrorDirExpr({ slug, sha }) {
  return `"$HOME"/${q(`${MIRROR_ROOT_REL}/${slug}/${sha}`)}`
}

/**
 * Idempotent hydrate script (POSIX sh + git + flock). Runs in its own subshell so its traps and fd 9 never leak
 * into a caller script; prints `${MIRROR_MARKER}<dir>` on success.
 */
export function buildMirrorHydrateScript({ url, sha, slug }) {
  if (!URL_RE.test(url) || !SHA40_RE.test(sha) || !slug)
    throw new MirrorSpecError('invalid mirror spec')
  // Explicit `|| exit` on every step: callers run this inside `|| { ... }`, where POSIX sh ignores `set -e`.
  return [
    '(',
    'umask 022',
    `R="$HOME"/${q(`${MIRROR_ROOT_REL}/${slug}`)}; D="$R"/${q(sha)}`,
    'mkdir -p "$R" || exit 1',
    'exec 9>"$R/.lock" || exit 1',
    `flock -w ${MIRROR_LOCK_WAIT_SEC} 9 || exit ${MIRROR_LOCK_EXIT_CODE}`,
    'if [ ! -f "$D.ok" ]; then',
    '  if [ -d "$D" ]; then chmod -R u+w "$D" && rm -rf "$D" || exit 1; fi',
    '  T="$R/.tmp-$$"; rm -rf "$T"',
    `  trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT`,
    '  git init -q "$T" || exit 1',
    `  git -C "$T" fetch -q --depth 1 --no-tags ${q(url)} ${q(sha)} || exit 1`,
    '  git -C "$T" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD || exit 1',
    `  [ "$(git -C "$T" rev-parse HEAD)" = ${q(sha)} ] || exit 1`,
    '  chmod -R a-w "$T" && mv "$T" "$D" && : > "$D.ok" || exit 1',
    'fi',
    `echo "${MIRROR_MARKER}$D"`,
    ')',
  ].join('\n')
}

/** The mirror dir printed by a hydrate run (null when the marker is absent). */
export function parseMirrorOutput(stdout) {
  const line = String(stdout ?? '')
    .split('\n')
    .find(l => l.startsWith(MIRROR_MARKER))
  return line ? line.slice(MIRROR_MARKER.length).trim() || null : null
}

function runBash(script, { env, timeoutMs }) {
  return new Promise(done => {
    let stdout = ''
    let stderr = ''
    const child = spawn('bash', ['-c', script], { env, stdio: ['ignore', 'pipe', 'pipe'] })
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    timer.unref?.()
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => {
      if (stderr.length < 4096) stderr += c
    })
    child.on('error', err =>
      done({ code: null, stdout, stderr: String(err?.code ?? 'spawn_failed') }),
    )
    child.on('close', code => {
      clearTimeout(timer)
      done({ code, stdout, stderr })
    })
  })
}

/** Hydrate (or reuse) a mirror on THIS node -> { ok, dir, cached, error? }. deps: { env, run }. */
export async function ensureMirror(spec, deps = {}) {
  const env = deps.env ?? process.env
  const marker = join(mirrorRoot(env), spec.slug, `${spec.sha}.ok`)
  const cached = existsSync(marker)
  const res = await (deps.run ?? runBash)(buildMirrorHydrateScript(spec), {
    env,
    timeoutMs: MIRROR_HYDRATE_TIMEOUT_MS,
  })
  const dir = res.code === 0 ? parseMirrorOutput(res.stdout) : null
  if (!dir)
    return {
      ok: false,
      dir: null,
      cached,
      error: `hydrate_exit_${res.code}: ${String(res.stderr).trim().split('\n').at(-1) ?? ''}`,
    }
  return { ok: true, dir, cached }
}

/** Validate a local `--target-mirror` dir (absolute, existing directory) -> its resolved path. */
export function resolveTargetMirror(dir, { cwd = process.cwd(), stat = statSync } = {}) {
  if (typeof dir !== 'string' || !dir.trim())
    throw new MirrorSpecError('--target-mirror needs a directory')
  const abs = isAbsolute(dir) ? resolve(dir) : resolve(cwd, dir)
  let st
  try {
    st = stat(abs)
  } catch (err) {
    throw new MirrorSpecError(`--target-mirror ${abs}: ${err?.code ?? 'unreadable'}`)
  }
  if (!st.isDirectory()) throw new MirrorSpecError(`--target-mirror ${abs} is not a directory`)
  return abs
}
