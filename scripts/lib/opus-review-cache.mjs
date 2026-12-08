/**
 * Shard planning, liveness watchdog, content-addressed verdict cache and stateful delta re-review for
 * scripts/opus-diff-review.mjs (the 8-Rule Opus seam gate).
 *
 * - Shard cache: P0-free shard verdicts live in `<cacheDir>/shards/<sha256>.json`, keyed by the canonical sorted
 *   (file, diff SHA-256) list + review-contract version + reviewer identity.
 * - Delta state: a complete review that leaves un-overridden P0s records `<cacheDir>/delta/<base>/<head>.json`;
 *   the next round over the same base whose head descends from it re-reviews only the delta + prior P0 list.
 * Cache I/O never breaks the gate: unreadable entries are a miss and write failures are reported on stderr.
 */
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, rmSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { writeFileAtomic } from '../sync-priorities.mjs'

/** Per-shard no-output stall watchdog: any stdout/stderr chunk resets it. */
export const STALL_TIMEOUT_SEC = 300
/** Per-shard hard runaway ceiling (wall-clock), independent of output. */
export const RUNAWAY_CEILING_SEC = 1800
/** Subsystem shard ceiling (~250-300 KB of diff): normal PRs review as ONE holistic session. */
export const SHARD_DIFF_BYTES = 280 * 1024
/** On-disk cache format; bump to invalidate every entry. */
export const CACHE_FORMAT_VERSION = 1
/** Cache entries older than this are pruned on write. */
export const CACHE_TTL_MS = 14 * 24 * 3600 * 1000
/** Newest entries kept per cache directory (bounded disk use). */
export const CACHE_MAX_ENTRIES = 2000

export const defaultReviewCacheDir = (env = process.env) =>
  env.KOVO_OPUS_REVIEW_CACHE_DIR || join(env.HOME || homedir(), '.cache', 'kovo', 'opus-review')

/**
 * Cache directory for a review, or '' (caching off). A hermetic KOVO_OPUS_REVIEW_CMD stub run only caches into
 * an explicit KOVO_OPUS_REVIEW_CACHE_DIR, so test verdicts never land in the shared production cache.
 */
export function resolveReviewCacheDir(env = process.env) {
  if (env.KOVO_OPUS_REVIEW_CMD && !env.KOVO_OPUS_REVIEW_CACHE_DIR) return ''
  return defaultReviewCacheDir(env)
}

export const sha256 = text => createHash('sha256').update(String(text)).digest('hex')

/** Who produced a verdict: the pinned model, or a hash of the hermetic stub command. */
export function reviewerIdentity(env, model) {
  return env.KOVO_OPUS_REVIEW_CMD
    ? `stub:${sha256(env.KOVO_OPUS_REVIEW_CMD).slice(0, 16)}`
    : `model:${model}`
}

/** Content address of one shard: canonical sorted (file, diff sha256) pairs + contract version + reviewer. */
export function shardCacheKey({ fileDiffs, contractVersion, reviewer }) {
  const parts = fileDiffs.map(({ file, diff }) => `${file}\0${sha256(diff)}`).sort()
  const header = [
    `format:${CACHE_FORMAT_VERSION}`,
    `contract:${contractVersion}`,
    `reviewer:${reviewer}`,
  ]
  return sha256([...header, ...parts].join('\n'))
}

/** Parsed JSON at `path`; missing is a silent miss, unreadable / corrupt is a reported miss. */
function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    if (err?.code !== 'ENOENT')
      process.stderr.write(`opus-review-cache: bad ${path} (${err.code || err.message}); miss\n`)
    return null
  }
}

function writeJson(path, value) {
  try {
    writeFileAtomic(path, `${JSON.stringify(value)}\n`)
    return true
  } catch (err) {
    process.stderr.write(
      `opus-review-cache: cannot write ${path} (${err.code || err.message}); not cached\n`,
    )
    return false
  }
}

/** Drop entries older than CACHE_TTL_MS and keep the newest `maxEntries` in one flat directory. */
export function pruneCacheDir(
  dir,
  { now = Date.now(), maxEntries = CACHE_MAX_ENTRIES, ttlMs = CACHE_TTL_MS } = {},
) {
  let names
  try {
    names = readdirSync(dir)
  } catch (err) {
    if (err?.code === 'ENOENT') return 0
    throw err
  }
  const entries = []
  for (const name of names) {
    const path = join(dir, name)
    try {
      entries.push({ path, mtimeMs: statSync(path).mtimeMs })
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err // removed concurrently by another pruner
    }
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs)
  const stale = entries.filter((e, i) => i >= maxEntries || now - e.mtimeMs > ttlMs)
  for (const e of stale) rmSync(e.path, { recursive: true, force: true })
  return stale.length
}

function pruneQuietly(dir) {
  try {
    pruneCacheDir(dir)
  } catch (err) {
    process.stderr.write(`opus-review-cache: prune of ${dir} failed (${err.code || err.message})\n`)
  }
}

/** A cached P0-free verdict for this shard key, or null. */
export function readShardCache(cacheDir, key) {
  if (!cacheDir) return null
  const hit = readJson(join(cacheDir, 'shards', `${key}.json`))
  if (
    !hit ||
    hit.format !== CACHE_FORMAT_VERSION ||
    hit.key !== key ||
    !Array.isArray(hit.findings)
  )
    return null
  if (hit.findings.some(f => f?.severity === 'P0')) return null
  return {
    reviewerVerdict: hit.reviewerVerdict === 'BLOCK' ? 'BLOCK' : 'PASS',
    findings: hit.findings,
  }
}

/** Store a shard verdict iff it has no P0 finding (only clean subsystems are ever reused). */
export function writeShardCache(cacheDir, key, { parsed, files, now = Date.now() }) {
  if (!cacheDir || parsed.findings.some(f => f.severity === 'P0')) return false
  const dir = join(cacheDir, 'shards')
  const ok = writeJson(join(dir, `${key}.json`), {
    format: CACHE_FORMAT_VERSION,
    key,
    files,
    reviewerVerdict: parsed.reviewerVerdict,
    findings: parsed.findings,
    ts: new Date(now).toISOString(),
  })
  if (ok) pruneQuietly(dir)
  return ok
}

const SHA_RE = /^[0-9a-f]{40,64}$/

/**
 * Latest delta state for this base whose recorded head is a strict ancestor of `head`, same reviewer and
 * contract. `isAncestor(a, b)` is supplied by the caller (git). Returns `{ priorHead, p0, findings }` or null.
 */
export function findDeltaState(cacheDir, { base, head, reviewer, contractVersion, isAncestor }) {
  if (!cacheDir || !SHA_RE.test(base)) return null
  const dir = join(cacheDir, 'delta', base)
  let names
  try {
    names = readdirSync(dir)
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    process.stderr.write(
      `opus-review-cache: cannot list ${dir} (${err.code || err.message}); full review\n`,
    )
    return null
  }
  const states = names
    .filter(n => n.endsWith('.json') && n !== `${head}.json`)
    .map(n => readJson(join(dir, n)))
    .filter(s => s?.format === CACHE_FORMAT_VERSION && s.base === base && SHA_RE.test(s.head))
    .filter(
      s => s.reviewer === reviewer && s.contractVersion === contractVersion && s.p0?.length > 0,
    )
    .sort((a, b) => String(b.ts).localeCompare(String(a.ts)))
  const prior = states.find(s => isAncestor(s.head, head))
  return prior ? { priorHead: prior.head, p0: prior.p0, findings: prior.findings || [] } : null
}

/** Record the outcome of a COMPLETE review that left un-overridden P0s (the next round's delta anchor). */
export function writeDeltaState(
  cacheDir,
  { base, head, reviewer, contractVersion, p0, findings, now = Date.now() },
) {
  if (!cacheDir || !p0.length || !SHA_RE.test(base) || !SHA_RE.test(head)) return false
  const ok = writeJson(join(cacheDir, 'delta', base, `${head}.json`), {
    format: CACHE_FORMAT_VERSION,
    base,
    head,
    reviewer,
    contractVersion,
    p0,
    findings,
    ts: new Date(now).toISOString(),
  })
  if (ok) pruneQuietly(join(cacheDir, 'delta'))
  return ok
}

/**
 * Delta re-review plan for one shard: the prior P0s on its files and its delta diff (prior head..head). A shard
 * with an empty delta AND no prior un-overridden P0 was fully reviewed last round, so it reuses that round's raw
 * findings on its files (overrides are re-applied from the current trailers by the caller).
 */
export function planDeltaShard({ shard, delta, deltaFileDiffs }) {
  const inShard = new Set(shard.files)
  const priorP0 = delta.p0.filter(f => inShard.has(f.file))
  const changed = deltaFileDiffs.filter(d => d.diff.trim())
  if (!changed.length && !priorP0.length) {
    const findings = delta.findings
      .filter(f => inShard.has(f.file))
      .map(({ overridden: _o, overrideReason: _r, ...raw }) => raw)
    return {
      reuse: {
        reviewerVerdict: findings.some(f => f.severity === 'P0') ? 'BLOCK' : 'PASS',
        findings,
      },
    }
  }
  const diff = changed.map(d => d.diff).join('')
  return { priorP0, diff, diffBytes: Buffer.byteLength(diff), deltaFiles: changed.map(d => d.file) }
}

/** Cut `text` to at most `maxBytes` UTF-8 bytes, ending on a line boundary. */
export function cutAtLine(text, maxBytes) {
  if (maxBytes <= 0) return ''
  const head = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8')
  const nl = head.lastIndexOf('\n')
  return nl >= 0 ? head.slice(0, nl + 1) : ''
}

/** Subsystem key of `file` at directory `depth` (0 = top-level dir); a file shallower than that keys on itself. */
const subsystemKey = (file, depth) => {
  const s = String(file).split('/')
  return s.length > depth + 1 ? s.slice(0, depth + 1).join('/') : file
}

const bytesOf = items => items.reduce((n, it) => n + it.cost, 0)
const byPath = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0)

/**
 * Pack path-sorted items into <= maxBytes bins, keeping whole directory subtrees together: each subtree at this
 * level goes into the first bin that still fits it (first-fit, path order); a subtree larger than maxBytes is
 * split one directory level deeper into its own bins.
 */
function packSubsystems(items, maxBytes, depth) {
  if (bytesOf(items) <= maxBytes || items.length <= 1) return [items]
  const groups = new Map()
  for (const it of items) {
    const key = subsystemKey(it.file, depth)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(it)
  }
  if (groups.size === 1) return packSubsystems(items, maxBytes, depth + 1)
  const bins = []
  for (const group of groups.values()) {
    const bytes = bytesOf(group)
    if (bytes > maxBytes) {
      bins.push(...packSubsystems(group, maxBytes, depth + 1))
      continue
    }
    const bin = bins.find(b => bytesOf(b) + bytes <= maxBytes)
    if (bin) bin.push(...group)
    else bins.push([...group])
  }
  return bins
}

/**
 * Split per-file diffs into subsystem-coherent review shards of <= `maxBytes`, never splitting or dropping a file.
 * A diff that fits is ONE shard. Otherwise files are grouped by directory subtree: whole sibling subtrees are
 * packed first-fit in path order, and a subtree larger than `maxBytes` is split one directory level deeper. A
 * single file whose own diff exceeds `maxBytes` is cut at a line boundary into an excerpt with an explicit marker.
 * Returns `[{ files, diff, truncatedFiles, diffBytes, totalDiffBytes, fileDiffs }]` (empty input -> one empty shard).
 */
export function planDiffShards(fileDiffs, maxBytes = SHARD_DIFF_BYTES) {
  const items = fileDiffs
    .map(({ file, diff, bytes = Buffer.byteLength(diff) }) => {
      if (bytes <= maxBytes) return { file, text: diff, diff, bytes, truncated: false }
      const marker = `[... ${file}: diff excerpt, ${bytes} bytes exceed the ${maxBytes}-byte per-file cap ...]\n`
      return {
        file,
        text: `${cutAtLine(diff, maxBytes - Buffer.byteLength(marker))}${marker}`,
        diff,
        bytes,
        truncated: true,
      }
    })
    .map(it => ({ ...it, cost: Buffer.byteLength(it.text) }))
    .sort(byPath)
  if (!items.length)
    return [
      { files: [], diff: '', truncatedFiles: [], diffBytes: 0, totalDiffBytes: 0, fileDiffs: [] },
    ]
  const bins = packSubsystems(items, maxBytes, 0).map(its => [...its].sort(byPath))
  return bins
    .sort((a, b) => byPath(a[0], b[0]))
    .map(its => {
      const diff = its.map(it => it.text).join('')
      return {
        files: its.map(it => it.file),
        diff,
        truncatedFiles: its.filter(it => it.truncated).map(it => it.file),
        diffBytes: Buffer.byteLength(diff),
        totalDiffBytes: its.reduce((n, it) => n + it.bytes, 0),
        fileDiffs: its.map(it => ({ file: it.file, diff: it.diff })),
      }
    })
}

/**
 * Arm the per-shard liveness watchdog on a spawned reviewer. `touch()` (call on every stdout/stderr chunk)
 * resets the `stallSec` no-output timer; `ceilingSec` is a hard runaway ceiling. On either, the detached
 * process group is SIGKILLed and `onTimeout(reason)` fires once. `clear()` disarms both timers.
 */
export function armReviewWatchdog({
  child,
  stallSec = STALL_TIMEOUT_SEC,
  ceilingSec = RUNAWAY_CEILING_SEC,
  onTimeout,
}) {
  let fired = false
  let stallTimer = null
  const fire = reason => {
    if (fired) return
    fired = true
    clearTimeout(stallTimer)
    clearTimeout(ceilingTimer)
    try {
      process.kill(-child.pid, 'SIGKILL')
    } catch (err) {
      if (err?.code !== 'ESRCH')
        process.stderr.write(
          `opus-diff-review: kill reviewer failed (${err.code || err.message})\n`,
        )
    }
    onTimeout(reason)
  }
  const ceilingTimer = setTimeout(
    () => fire(`timeout: runaway ceiling of ${ceilingSec}s exceeded`),
    ceilingSec * 1000,
  )
  const touch = () => {
    if (fired) return
    clearTimeout(stallTimer)
    stallTimer = setTimeout(
      () => fire(`timeout: stalled, no reviewer output for ${stallSec}s`),
      stallSec * 1000,
    )
  }
  touch()
  return {
    touch,
    clear: () => {
      fired = true
      clearTimeout(stallTimer)
      clearTimeout(ceilingTimer)
    },
  }
}
