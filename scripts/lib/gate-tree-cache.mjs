/**
 * Content-addressed merge-gate PASS cache for scripts/merge-batch.mjs (C29-LATENCY S3).
 *
 * A PASS of the gate on a merged tip is recorded as a git note on the tip's TREE object under
 * `refs/notes/gate-cache`. A later gate on any commit with the identical tree skips the redundant
 * worker-gate.sh run — but only when every key component matches exactly:
 *   - the tip tree SHA (`<tip>^{tree}`),
 *   - the base tree SHA (the gate diffs against KOVO_CONTRACT_BASE, so the same tip on another base is a miss),
 *   - the gate fingerprint (cache version + gate command + tip-tree blob ids of the scripts it names),
 * re-derived into a sha256 digest that must also match. Only PASS verdicts are cached (a flaky FAIL never
 * sticks). `KOVO_GATE_CACHE_BYPASS=1` forces a fresh gate run (the fresh PASS is still recorded).
 *
 * `git(cwd, args, { env, allowFail })` => `{ ok, out, err }` is injected by the caller.
 */
import { createHash } from 'node:crypto'

export const GATE_CACHE_REF = 'refs/notes/gate-cache'
export const GATE_CACHE_VERSION = 'gate-cache-v1'
export const GATE_CACHE_BYPASS_ENV = 'KOVO_GATE_CACHE_BYPASS'
/** Distinct (base tree, gate) entries kept per tip tree; the oldest are pruned first. */
const MAX_ENTRIES_PER_TREE = 16
const ENTRY_RE =
  /^gate-cache: PASS ([0-9a-f]{64}) tree=([0-9a-f]{40,64}) base-tree=([0-9a-f]{40,64}) gate=([0-9a-f]{64})(?: |$)/
/** Repo-relative script paths named by the gate command (e.g. `bash scripts/worker-gate.sh`). */
const GATE_SCRIPT_RE =
  /(?:^|[\s'"=])((?:scripts|tests|foundry)\/[A-Za-z0-9._/-]+\.(?:sh|mjs|ts|js))/g

const sha256 = s => createHash('sha256').update(s).digest('hex')

function treeOf(git, repo, sha) {
  const r = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{tree}`], { allowFail: true })
  if (!r.ok || !r.out) throw new Error(`gate-cache: ${sha} does not resolve to a tree`)
  return r.out
}

/** Gate fingerprint: cache version + exact gate command + the tip-tree blob id of every script it names. */
export function gateFingerprint(git, repo, tipSha, gateCmd) {
  const scripts = [...new Set([...String(gateCmd).matchAll(GATE_SCRIPT_RE)].map(m => m[1]))].sort()
  const blobs = scripts.map(p => {
    const r = git(repo, ['rev-parse', '--verify', '--quiet', `${tipSha}:${p}`], { allowFail: true })
    return `${p}=${r.ok && r.out ? r.out : 'absent'}`
  })
  return sha256([GATE_CACHE_VERSION, gateCmd, ...blobs].join('\n'))
}

/** Full cache key for gating `tipSha` against `baseSha` with `gateCmd`. Throws when either SHA is unresolvable. */
export function gateCacheKey(git, repo, { baseSha, tipSha, gateCmd }) {
  const tree = treeOf(git, repo, tipSha)
  const baseTree = treeOf(git, repo, baseSha)
  const gate = gateFingerprint(git, repo, tipSha, gateCmd)
  return {
    tree,
    baseTree,
    gate,
    digest: sha256(`${GATE_CACHE_VERSION}|${tree}|${baseTree}|${gate}`),
  }
}

function readEntries(git, repo, tree) {
  const r = git(repo, ['notes', `--ref=${GATE_CACHE_REF}`, 'show', tree], { allowFail: true })
  return r.ok ? r.out.split('\n').filter(l => ENTRY_RE.test(l)) : []
}

/** Strict lookup: a hit needs an entry whose digest, tree, base tree and gate fingerprint ALL match `key`. */
export function lookupGateCache(git, repo, key, env = process.env) {
  if (env[GATE_CACHE_BYPASS_ENV] === '1') return { hit: false, reason: 'bypass' }
  for (const line of readEntries(git, repo, key.tree)) {
    const m = ENTRY_RE.exec(line)
    if (m[1] === key.digest && m[2] === key.tree && m[3] === key.baseTree && m[4] === key.gate)
      return { hit: true, entry: line }
  }
  return { hit: false, reason: 'miss' }
}

/** Record a gate PASS for `key` (replaces an older entry with the same digest). Returns false (with a warning) on failure. */
export function recordGatePass(git, repo, key, { host = '', env } = {}) {
  const keep = readEntries(git, repo, key.tree)
    .filter(l => ENTRY_RE.exec(l)[1] !== key.digest)
    .slice(-(MAX_ENTRIES_PER_TREE - 1))
  const where = String(host || 'local')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .slice(0, 64)
  const stamp = `host=${where} at=${new Date().toISOString()}`
  const entry = `gate-cache: PASS ${key.digest} tree=${key.tree} base-tree=${key.baseTree} gate=${key.gate} ${stamp}`
  const r = git(
    repo,
    ['notes', `--ref=${GATE_CACHE_REF}`, 'add', '-f', '-m', [...keep, entry].join('\n'), key.tree],
    { env, allowFail: true },
  )
  if (!r.ok)
    process.stderr.write(
      `merge-batch: warning: gate-cache note for tree ${key.tree.slice(0, 8)} not recorded: ${(r.err || '').split('\n').pop()}\n`,
    )
  return r.ok
}
