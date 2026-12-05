#!/usr/bin/env node
/**
 * Tier 1 pre-merge 8-Rule Claude Opus Architecture & Seam Gate.
 *
 * Reviews `<base>..<head>` with a pinned, read-only Claude Opus session (caller-tracing prompt, strict
 * JSON verdict). Runs IN PARALLEL with the merge gate from scripts/merge-batch.mjs, so it adds ~0s
 * wall-clock. Never deadlocks: a timeout, crash, model downgrade, or malformed output degrades to
 * `DEGRADED_ASYNC` (exit 0) and is logged to the review queue for Tier 2 async post-merge review.
 *
 * Speed + exhaustiveness: each prompt carries a compact `git diff --stat` plus a `-U2` production diff shard
 * (<= 48 KB). Diffs that fit run as ONE shard (zero extra overhead); larger diffs are split on file boundaries into
 * balanced <= 48 KB shards reviewed IN PARALLEL (up to MAX_PARALLEL_SHARDS at once, all inside the single
 * `--timeout-sec` deadline) and every shard's findings are merged + deduplicated into ONE verdict, so no changed
 * production file is ever silently dropped. Only a single file whose own diff exceeds 48 KB is shown as an excerpt
 * (explicit notice). The reviewer verifies ONLY newly introduced exports/options/fields with `--max-turns 4`.
 *
 * Review queue (shared with scripts/wave-post-review.mjs): `{ version: 1, entries: [...], waves: [...] }`. Both
 * tools read, normalize, and preserve BOTH arrays through updateReviewQueue (lock + atomic rename + bounded
 * history); legacy bare arrays and partial objects are normalized, corrupt files are never overwritten.
 *
 * Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>] [--timeout-sec 120]
 *          [--queue-file <path>] [--json]
 * Env:   KOVO_OPUS_REVIEW_CMD     hermetic stub run via `bash -c` instead of `claude` (gets
 *                                KOVO_REVIEW_PROMPT_FILE / KOVO_REVIEW_BASE / KOVO_REVIEW_HEAD /
 *                                KOVO_REVIEW_SHARD=<i>/<n>), once per shard
 *        KOVO_REVIEW_QUEUE_FILE   audit queue (default ~/.config/kovo/review-queue.json)
 * Exit:  0 PASS / DEGRADED_ASYNC / skipped, 1 BLOCK (un-overridden P0), 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { CLAUDE_KILL_SWITCH_ENV, DEFAULT_EXPECTED_MODEL, REVIEW_TOOLS, isExpectedModel } from './dispatch-worker.mjs'
import { writeFileAtomic } from './sync-priorities.mjs'

export const DEFAULT_TIMEOUT_SEC = 120
/** Hard turn ceiling passed to `claude --print --max-turns`: diff is inline, so a few targeted Greps suffice. */
export const REVIEWER_MAX_TURNS = 4
export const REVIEW_MODEL = DEFAULT_EXPECTED_MODEL
export const RULE_IDS = Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
/** R8 (layer / god-file creep) is advisory: always P1, never blocks a merge. */
export const ADVISORY_RULES = Object.freeze(['R8'])
/** Bounded audit history kept in the queue file (`entries` from this gate, `waves` from wave-post-review). */
export const QUEUE_MAX_ENTRIES = 500
export const QUEUE_MAX_WAVES = 200
export const QUEUE_VERSION = 1
/**
 * Inline production-diff ceiling per review shard. Larger diffs are sharded on file boundaries; only a single file
 * whose own diff exceeds it is cut at a line boundary into an excerpt with an explicit notice.
 */
export const MAX_PROMPT_DIFF_BYTES = 48 * 1024
/** Review shards run concurrently (each is one `claude --print` session); extra shards queue behind them. */
export const MAX_PARALLEL_SHARDS = 4
/** Unified-diff context lines for the inline production diff. */
export const PROMPT_DIFF_CONTEXT_LINES = 2
/** `git diff --stat` ceiling in the prompt. */
export const MAX_PROMPT_DIFF_STAT_BYTES = 6 * 1024
/** Reviewer stdout ceiling (claude json envelope is a few KB; anything larger is malformed). */
export const MAX_REVIEW_STDOUT_BYTES = 4 << 20
export const MIN_OVERRIDE_REASON_CHARS = 8
const QUEUE_LOCK_WAIT_MS = 2_000
const QUEUE_LOCK_STALE_MS = 30_000

export const USAGE = `Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>]
         [--timeout-sec ${DEFAULT_TIMEOUT_SEC}] [--queue-file <path>] [--json]

8-Rule Claude Opus Architecture & Seam Gate over <base>..<head>. Exit 0 PASS / DEGRADED_ASYNC,
1 BLOCK (un-overridden P0 finding), 2 usage error. Override a rule with a commit trailer:
  Review-override: R2 <concrete reason, >= ${MIN_OVERRIDE_REASON_CHARS} chars>
`

export const defaultQueueFile = (env = process.env) => env.KOVO_REVIEW_QUEUE_FILE || join(env.HOME || homedir(), '.config', 'kovo', 'review-queue.json')

function git(cwd, args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 256 << 20 })
  if (r.status !== 0) throw new Error(`git ${args.join(' ')} failed (${r.status}): ${(r.stderr || '').trim().split('\n').pop()}`)
  return r.stdout
}

/** Production/infra paths the gate reviews: src/**, worker/**, scripts/** minus tests, docs, script-side JSON. */
export function isProdFile(path) {
  const p = String(path).replace(/^\.\//, '')
  if (!/^(src|worker|scripts)\//.test(p)) return false
  if (/\.md$/i.test(p)) return false
  if (/\.json$/i.test(p) && p.startsWith('scripts/')) return false
  return true
}

export function changedProdFiles(cwd, base, head = 'HEAD') {
  return git(cwd, ['diff', '--name-only', '--no-renames', base, head]).split('\n').filter(Boolean).filter(isProdFile)
}

const OVERRIDE_RE = /^\s*Review-override:\s+(R[1-8])\s+(.+?)\s*$/i
const PLACEHOLDER_REASON_RE = /^(<[^>]*>|tbd|todo|n\/a|none|placeholder|reason)\.?$/i

/** `Review-override: R<n> <reason>` trailers across base..head (invalid / placeholder reasons are rejected). */
export function parseOverrides(cwd, base, head = 'HEAD') {
  const log = git(cwd, ['log', '--format=%H%x1f%B%x1e', `${base}..${head}`])
  const overrides = []
  const rejected = []
  for (const rec of log.split('\x1e')) {
    const [sha, body = ''] = rec.replace(/^\n/, '').split('\x1f')
    for (const line of body.split('\n')) {
      const m = OVERRIDE_RE.exec(line)
      if (!m) continue
      const ruleId = m[1].toUpperCase()
      const reason = m[2].trim()
      if (reason.length < MIN_OVERRIDE_REASON_CHARS || PLACEHOLDER_REASON_RE.test(reason)) rejected.push({ ruleId, reason, commit: sha.trim() })
      else overrides.push({ ruleId, reason, commit: sha.trim() })
    }
  }
  return { overrides, rejected }
}

export function buildPrompt({
  base,
  head,
  files,
  diff,
  diffStat = '',
  truncatedFiles = [],
  diffBytes = Buffer.byteLength(diff),
  totalDiffBytes = diffBytes,
  allFiles = files,
  shardIndex = 1,
  shardCount = 1,
}) {
  const truncated = truncatedFiles.length > 0
  const sharded = shardCount > 1
  return `You are the Kovo pre-merge Architecture & Seam Gate (defensive security scanner codebase).
Review ONLY the production diff below (${base}..${head}). Report real architecture/seam defects; ZERO style
nitpicks, naming opinions, or speculative concerns. Never quote raw probe/exploit strings in proofs; refer to
them by class.

SPEED CONTRACT (hard limit: ${REVIEWER_MAX_TURNS} turns, then you are cut off and the review is lost):
- The diff is inline below; do NOT re-read changed files that are already shown in full.
- Verify ONLY symbols NEWLY introduced by this diff (exports, tools, options, return fields): at most one or two
  targeted Grep calls for their callers in src/ and worker/. Do not wander into unrelated files or modules.
- Then emit your JSON verdict IMMEDIATELY. A candidate you could not confirm within budget is NOT reported.

EXHAUSTIVE CONTRACT (one pass, no follow-up rounds):
- Check EVERY rule R1-R8 against EVERY file in the diff below, file by file. Do not stop after the first one or
  two findings: report EVERY P0 violation in EVERY file shown, each as its own finding.
- A missed violation costs a full extra merge round; a complete list in this single reply is the goal.

Rules (report a finding only when the rule is clearly violated AND not covered by its allowlist):
R1 (P0) Hollow wiring & orphan exports: a new export/tool/option/return field with no live production caller in
   src/ or worker/, or a caller that silently drops a meaningful return field (e.g. redirect, SurfaceDelta,
   credentialFingerprint, codeLocations). Allowlist: test helpers under tests/; CLI entry points in scripts/.
R2 (P0) Semantic regex / keyword heuristics: regexes or hardcoded English word lists that guess auth, roles,
   sensitivity, PII, or error semantics (e.g. matching words like admin/owner/billing/secret, or a path
   substring check for an admin segment). Allowlist: wire/protocol/syntax parsers (HTTP headers, URL
   templates, UUID/JWT format, ANSI stripping, AST tokens, git trailers, CLI flags).
R3 (P0) Arbitrary unscaled caps: magic .slice(0, N), fixed limits, or silent array truncation in src/server/**
   or worker/**. Allowlist: ceilings registered in src/server/run-safety-budgets.ts with truncation telemetry.
R4 (P0) Target-app heuristics: hardcoded benchmark/target app names or app-specific routes/tables inside
   src/server/** or worker/**. Allowlist: benchmarks/**, foundry/**, tests/**.
R5 (P0) Pipeline feature flags & dual paths: new default-OFF pipeline/stage flags (KOVO_V*, KOVO_ENABLE_*, ...)
   or a second implementation added beside an existing path instead of replacing it. Allowlist: operational
   config (KOVO_DATA_DIR, timeouts, KOVO_OFFLINE, opt-out kill switches).
R6 (P0) Mode parity & silent fallbacks: catch {} error erasure, silent {} tool-arg fallback, or a shared
   capability wired into only agentic or only --no-llm mode. Allowlist: explicit non-fatal telemetry in
   telemetry.ts; best-effort cleanup catches with a comment.
R7 (P0 for leaks that grow per run, else P1) State / cache / budget leaks: mutating messages[0] (KV prefix
   drift), unbounded per-run maps/buffers, missing canaryRunId or cleanup.
R8 (P1 only, never blocks) Layer & god-file creep: leaky cross-layer imports (e.g. engine/ running raw SQL),
   duplicated tool/contract tables, new god-functions.

Reply with STRICT JSON ONLY (no prose, no markdown fences), exactly this shape:
{"verdict":"PASS"|"BLOCK","findings":[{"severity":"P0"|"P1","ruleId":"R1".."R8","file":"repo/relative/path","line":123,"edge":"optional caller->callee edge","proof":"concise proof"}]}
Use "verdict":"PASS" with "findings":[] when nothing qualifies.

Changed production files (${allFiles.length}):
${allFiles.map((f) => `- ${f}`).join('\n')}
${sharded ? `
REVIEW SHARD ${shardIndex} of ${shardCount}: this review covers ONLY the ${files.length} file(s) below; the other
shards review the remaining files in parallel. Report findings for these files only, exhaustively:
${files.map((f) => `- ${f}`).join('\n')}
` : ''}
Diff stat (whole range):
${diffStat.trim() || '(empty)'}
${truncated ? `
DIFF EXCERPT: showing ${diffBytes} of ${totalDiffBytes} bytes (per-file cap ${MAX_PROMPT_DIFF_BYTES}). The diff of each file below
alone exceeds the cap and is shown as a leading excerpt; Grep them ONLY for the newly introduced symbols named
in the stat/diff, never Read them whole:
${truncatedFiles.map((f) => `- ${f}`).join('\n')}
` : ''}
Production diff (-U${PROMPT_DIFF_CONTEXT_LINES}):
${diff}
`
}

/** Cut `text` to at most `maxBytes` UTF-8 bytes, ending on a line boundary. */
function cutAtLine(text, maxBytes) {
  if (maxBytes <= 0) return ''
  const head = Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8')
  const nl = head.lastIndexOf('\n')
  return nl >= 0 ? head.slice(0, nl + 1) : ''
}

/** Compact `git diff --stat` over the whole range, bounded by MAX_PROMPT_DIFF_STAT_BYTES. */
export function collectDiffStat(cwd, base, head) {
  const stat = git(cwd, ['diff', '--no-color', '--no-renames', '--stat=120,80', base, head])
  if (Buffer.byteLength(stat) <= MAX_PROMPT_DIFF_STAT_BYTES) return stat
  return `${cutAtLine(stat, MAX_PROMPT_DIFF_STAT_BYTES)}[diff stat truncated at ${MAX_PROMPT_DIFF_STAT_BYTES} bytes]\n`
}

/** Per-file `-U2` production diffs (whole, unbounded) in `files` order: `[{ file, diff, bytes }]`. */
export function collectFileDiffs(cwd, base, head, files) {
  return files.map((file) => {
    const diff = git(cwd, ['diff', '--no-color', '--no-renames', `-U${PROMPT_DIFF_CONTEXT_LINES}`, base, head, '--', file])
    return { file, diff, bytes: Buffer.byteLength(diff) }
  })
}

/**
 * Split per-file diffs into balanced review shards of <= `maxBytes` each, never splitting or dropping a file.
 * A diff that fits in `maxBytes` is ONE shard. Otherwise files are packed largest-first into the least-loaded
 * shard that still fits (starting from ceil(total / maxBytes) shards, opening another only when none fits), and
 * each shard lists its files in the original order. A single file whose own diff exceeds `maxBytes` is cut at a
 * line boundary into an excerpt with an explicit marker and reported in that shard's `truncatedFiles`.
 * Returns `[{ files, diff, truncatedFiles, diffBytes, totalDiffBytes }]` (empty input -> one empty shard).
 */
export function planDiffShards(fileDiffs, maxBytes = MAX_PROMPT_DIFF_BYTES) {
  const items = fileDiffs.map(({ file, diff, bytes = Buffer.byteLength(diff) }, order) => {
    if (bytes <= maxBytes) return { file, order, text: diff, bytes, truncated: false }
    const marker = `[... ${file}: diff excerpt, ${bytes} bytes exceed the ${maxBytes}-byte per-file cap ...]\n`
    const text = `${cutAtLine(diff, maxBytes - Buffer.byteLength(marker))}${marker}`
    return { file, order, text, bytes, truncated: true }
  })
  const cost = (it) => Buffer.byteLength(it.text)
  const total = items.reduce((n, it) => n + cost(it), 0)
  const bins = Array.from({ length: Math.max(1, Math.ceil(total / maxBytes)) }, () => ({ items: [], bytes: 0 }))
  for (const it of [...items].sort((a, b) => cost(b) - cost(a) || a.order - b.order)) {
    let best = null
    for (const bin of bins) if (bin.bytes + cost(it) <= maxBytes && (!best || bin.bytes < best.bytes)) best = bin
    if (!best) bins.push((best = { items: [], bytes: 0 }))
    best.items.push(it)
    best.bytes += cost(it)
  }
  const shards = bins
    .filter((bin) => bin.items.length)
    .map((bin) => bin.items.sort((a, b) => a.order - b.order))
    .sort((a, b) => a[0].order - b[0].order)
    .map((its) => {
      const diff = its.map((it) => it.text).join('')
      return {
        files: its.map((it) => it.file),
        diff,
        truncatedFiles: its.filter((it) => it.truncated).map((it) => it.file),
        diffBytes: Buffer.byteLength(diff),
        totalDiffBytes: its.reduce((n, it) => n + it.bytes, 0),
      }
    })
  return shards.length ? shards : [{ files: [], diff: '', truncatedFiles: [], diffBytes: 0, totalDiffBytes: 0 }]
}

/** `collectFileDiffs` + `planDiffShards`: the review shards for `files` over base..head. */
export function collectDiffShards(cwd, base, head, files, maxBytes = MAX_PROMPT_DIFF_BYTES) {
  return planDiffShards(collectFileDiffs(cwd, base, head, files), maxBytes)
}

function extractJson(text) {
  const s = String(text).trim().replace(/^```(?:json)?\s*\n?/i, '').replace(/\n?```\s*$/, '').trim()
  try { return JSON.parse(s) } catch { /* fall through to the outermost-object scan */ }
  const a = s.indexOf('{')
  const b = s.lastIndexOf('}')
  if (a < 0 || b <= a) throw new Error('no JSON object in reviewer output')
  return JSON.parse(s.slice(a, b + 1))
}

function normalizeFile(file, cwd) {
  let f = String(file || '').trim().replace(/^\.\//, '')
  if (cwd && isAbsolute(f)) f = relative(resolve(cwd), f)
  return f
}

/**
 * Parse reviewer stdout: a claude `--output-format json` envelope (checked for is_error / model downgrade)
 * or a bare verdict object. Throws on anything malformed (the caller degrades to DEGRADED_ASYNC).
 */
export function parseReviewOutput(stdout, { cwd = '', expectedModel = REVIEW_MODEL } = {}) {
  let obj = extractJson(stdout)
  if (obj && typeof obj === 'object' && !('verdict' in obj) && typeof obj.result === 'string') {
    if (obj.is_error) throw new Error(`reviewer error envelope (${obj.subtype || 'is_error'})`)
    const models = Object.keys(obj.modelUsage || {})
    if (models.length && !models.some((m) => isExpectedModel(m, expectedModel))) throw new Error(`model-mismatch: ${models.join(',')}`)
    obj = extractJson(obj.result)
  }
  if (!obj || !['PASS', 'BLOCK'].includes(obj.verdict) || !Array.isArray(obj.findings)) throw new Error('reviewer JSON missing verdict/findings')
  const findings = obj.findings.map((f, i) => {
    const ruleId = String(f?.ruleId || '').toUpperCase()
    const severity = String(f?.severity || '').toUpperCase()
    if (!RULE_IDS.includes(ruleId) || !['P0', 'P1'].includes(severity)) throw new Error(`finding #${i} has invalid ruleId/severity`)
    const out = { severity: ADVISORY_RULES.includes(ruleId) ? 'P1' : severity, ruleId, file: normalizeFile(f.file, cwd), line: Number.isInteger(f.line) ? f.line : null, proof: String(f.proof || '') }
    if (f.edge) out.edge = String(f.edge)
    return out
  })
  return { reviewerVerdict: obj.verdict, findings }
}

/**
 * Merge findings from every review shard into one list. A finding repeated by another shard (same rule + file +
 * line, or same proof when no line) collapses into its first occurrence, upgraded to P0 when any copy is P0;
 * findings within one shard are kept verbatim. First-seen order is preserved.
 */
export function mergeShardFindings(findingLists) {
  const out = []
  const seen = new Map()
  findingLists.forEach((list, shard) => {
    for (const f of list) {
      const key = [f.ruleId, f.file, f.line ?? `proof:${f.proof}`].join('\0')
      const prev = seen.get(key)
      if (!prev || prev.shard === shard) { seen.set(key, { shard, index: out.length }); out.push(f); continue }
      if (f.severity === 'P0' && out[prev.index].severity !== 'P0') out[prev.index] = f
    }
  })
  return out
}

/** Run `fn(item, index)` over `items` with at most `limit` in flight; results keep input order. */
async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const i = next
      next += 1
      results[i] = await fn(items[i], i)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

/** Downgrade overridden rule findings; BLOCK iff an un-overridden P0 remains. */
export function applyOverrides(findings, overrides) {
  const ruled = new Map(overrides.map((o) => [o.ruleId, o]))
  const out = findings.map((f) => (ruled.has(f.ruleId) ? { ...f, overridden: true, overrideReason: ruled.get(f.ruleId).reason } : { ...f, overridden: false }))
  const blocking = out.filter((f) => f.severity === 'P0' && !f.overridden)
  return { verdict: blocking.length ? 'BLOCK' : 'PASS', findings: out, blocking }
}

function sleepMs(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms) }

/** A review queue file that is not JSON / not a queue object: callers must refuse to overwrite it. */
export class ReviewQueueFormatError extends Error {}

/**
 * Normalize any on-disk review-queue value to the canonical `{ version: 1, entries, waves }` shape shared by
 * opus-diff-review (`entries`) and wave-post-review (`waves`). Legacy bare arrays are `entries`; a partial
 * `{ entries }` / `{ waves }` gains the missing array. Throws ReviewQueueFormatError for non-object values or
 * non-array `entries` / `waves` (never guessed into an empty history).
 */
export function normalizeReviewQueue(value) {
  if (Array.isArray(value)) return { version: QUEUE_VERSION, entries: value, waves: [] }
  if (!value || typeof value !== 'object') throw new ReviewQueueFormatError(`expected a JSON object, got ${value === null ? 'null' : typeof value}`)
  const { entries = [], waves = [] } = value
  if (!Array.isArray(entries)) throw new ReviewQueueFormatError('"entries" is not an array')
  if (!Array.isArray(waves)) throw new ReviewQueueFormatError('"waves" is not an array')
  return { ...value, version: QUEUE_VERSION, entries, waves }
}

/** Read + normalize a queue file; a missing or blank file is an empty queue. */
export function readReviewQueue(queueFile) {
  let raw = ''
  try { raw = readFileSync(queueFile, 'utf8') } catch (err) { if (err?.code !== 'ENOENT') throw err }
  if (!raw.trim()) return normalizeReviewQueue({})
  let value
  try { value = JSON.parse(raw) } catch (err) { throw new ReviewQueueFormatError(`not valid JSON (${err.message})`) }
  return normalizeReviewQueue(value)
}

function acquireQueueLock(lock) {
  const deadline = Date.now() + QUEUE_LOCK_WAIT_MS
  for (;;) {
    try { return openSync(lock, 'wx') } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      try { if (Date.now() - statSync(lock).mtimeMs > QUEUE_LOCK_STALE_MS) rmSync(lock, { force: true }) } catch { /* lock released concurrently; retry */ }
      if (Date.now() > deadline) { process.stderr.write(`review-queue: lock busy (${lock}); writing unlocked\n`); return -1 }
      sleepMs(25)
    }
  }
}

/**
 * The ONE read-modify-write path for the shared review queue: short O_EXCL lock, read + normalize (preserving
 * BOTH `entries` and `waves`), `mutate(queue)` in place, bound history (QUEUE_MAX_ENTRIES / QUEUE_MAX_WAVES),
 * atomic rename. Throws ReviewQueueFormatError (file untouched) when the existing file is corrupt.
 */
export function updateReviewQueue(queueFile, mutate) {
  mkdirSync(dirname(queueFile), { recursive: true, mode: 0o700 })
  const lock = `${queueFile}.lock`
  const fd = acquireQueueLock(lock)
  try {
    const queue = readReviewQueue(queueFile)
    mutate(queue)
    queue.entries = queue.entries.slice(-QUEUE_MAX_ENTRIES)
    queue.waves = queue.waves.slice(-QUEUE_MAX_WAVES)
    writeFileAtomic(queueFile, `${JSON.stringify(queue, null, 2)}\n`)
    return queue
  } finally {
    if (fd >= 0) { closeSync(fd); rmSync(lock, { force: true }) }
  }
}

/**
 * Append gate entries (keeps the last QUEUE_MAX_ENTRIES, preserves `waves`). Never throws for a corrupt queue
 * file (the merge path must not crash on audit bookkeeping): it refuses to overwrite and warns on stderr.
 */
export function appendQueue(queueFile, entries) {
  if (!entries.length) return null
  try {
    return updateReviewQueue(queueFile, (q) => { q.entries.push(...entries) })
  } catch (err) {
    if (!(err instanceof ReviewQueueFormatError)) throw err
    process.stderr.write(`opus-diff-review: review queue ${queueFile} is not a valid queue file (${err.message}); refusing to overwrite, ${entries.length} audit entr${entries.length === 1 ? 'y' : 'ies'} not recorded\n`)
    return null
  }
}

/** Read-only, pinned-model, turn-capped `claude --print` argv for the reviewer. */
export function claudeReviewArgs() {
  return ['-p', '--safe-mode', '--tools', REVIEW_TOOLS, '--no-session-persistence', '--model', REVIEW_MODEL, '--max-turns', String(REVIEWER_MAX_TURNS), '--output-format', 'json']
}

/** Run the reviewer (claude or the KOVO_OPUS_REVIEW_CMD stub) with a hard timeout that kills the process group. */
export function runReviewer({ cwd, prompt, promptFile, base, head, timeoutSec, env = process.env, shard = '1/1' }) {
  const stub = env.KOVO_OPUS_REVIEW_CMD || ''
  const childEnv = {
    ...env,
    ...CLAUDE_KILL_SWITCH_ENV,
    KOVO_REVIEW_PROMPT_FILE: promptFile,
    KOVO_REVIEW_BASE: base,
    KOVO_REVIEW_HEAD: head,
    KOVO_REVIEW_SHARD: shard,
  }
  const [cmd, args] = stub
    ? ['bash', ['-c', stub]]
    : ['claude', claudeReviewArgs()]
  return new Promise((done) => {
    let settled = false
    let out = ''
    let overflow = false
    const finish = (r) => { if (!settled) { settled = true; clearTimeout(timer); done(r) } }
    const child = spawn(cmd, args, { cwd, env: childEnv, stdio: ['pipe', 'pipe', 'ignore'], detached: true })
    const timer = setTimeout(() => {
      try { process.kill(-child.pid, 'SIGKILL') } catch { /* already exited */ }
      finish({ ok: false, reason: `timeout after ${timeoutSec}s` })
    }, timeoutSec * 1000)
    child.stdout.on('data', (c) => { if (out.length + c.length > MAX_REVIEW_STDOUT_BYTES) overflow = true; else out += c })
    child.stdin.on('error', () => { /* reviewer stub that never reads stdin: EPIPE is expected */ })
    child.on('error', (err) => finish({ ok: false, reason: `spawn-error: ${err.code || err.message}` }))
    child.on('close', (code, signal) => {
      if (overflow) finish({ ok: false, reason: `reviewer stdout exceeded ${MAX_REVIEW_STDOUT_BYTES} bytes` })
      else if (code !== 0) finish({ ok: false, reason: `reviewer exit ${code ?? signal}` })
      else finish({ ok: true, stdout: out })
    })
    child.stdin.end(prompt)
  })
}

/** Full review over base..head. Never throws for reviewer failures (those degrade); git/usage errors do throw. */
export async function runReview({ base, head = 'HEAD', cwd = process.cwd(), timeoutSec = DEFAULT_TIMEOUT_SEC, queueFile = defaultQueueFile(), env = process.env, now = Date.now }) {
  const t0 = now()
  const baseSha = git(cwd, ['rev-parse', '--verify', `${base}^{commit}`]).trim()
  const headSha = git(cwd, ['rev-parse', '--verify', `${head}^{commit}`]).trim()
  const files = changedProdFiles(cwd, baseSha, headSha)
  const ts = new Date(t0).toISOString()
  const done = (r) => ({ base: baseSha, head: headSha, files, ...r, elapsedMs: now() - t0 })
  if (!files.length) return done({ verdict: 'PASS', skipped: true, reason: 'no_prod_files', findings: [], overrides: [] })
  const { overrides, rejected } = parseOverrides(cwd, baseSha, headSha)
  for (const r of rejected) process.stderr.write(`opus-diff-review: ignoring Review-override ${r.ruleId} on ${r.commit.slice(0, 8)} (reason must be concrete, >= ${MIN_OVERRIDE_REASON_CHARS} chars)\n`)
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-opus-review-'))
  try {
    const diffStat = collectDiffStat(cwd, baseSha, headSha)
    const shards = collectDiffShards(cwd, baseSha, headSha, files)
    // One wall-clock ceiling for the whole review: shards queued behind MAX_PARALLEL_SHARDS get the time left.
    const deadline = Date.now() + timeoutSec * 1000
    const results = await mapWithConcurrency(shards, MAX_PARALLEL_SHARDS, async (shard, i) => {
      const label = `${i + 1}/${shards.length}`
      const remainingSec = (deadline - Date.now()) / 1000
      if (remainingSec <= 0) return { shard, label, parsed: null, reason: `timeout after ${timeoutSec}s (shard not started)` }
      const promptFile = join(tmp, `prompt-${i + 1}.md`)
      const prompt = buildPrompt({
        base: baseSha,
        head: headSha,
        allFiles: files,
        diffStat,
        shardIndex: i + 1,
        shardCount: shards.length,
        ...shard,
      })
      writeFileSync(promptFile, prompt, { mode: 0o600 })
      const rr = await runReviewer({ cwd, prompt, promptFile, base: baseSha, head: headSha, timeoutSec: remainingSec, env, shard: label })
      if (!rr.ok) return { shard, label, parsed: null, reason: rr.reason }
      try {
        return { shard, label, parsed: parseReviewOutput(rr.stdout, { cwd }), reason: '' }
      } catch (err) {
        return { shard, label, parsed: null, reason: `malformed reviewer output: ${err.message}` }
      }
    })
    const ok = results.filter((r) => r.parsed)
    const failed = results.filter((r) => !r.parsed)
    const reason =
      shards.length === 1
        ? failed.map((r) => r.reason).join('')
        : failed.map((r) => `shard ${r.label} (${r.shard.files.join(', ')}): ${r.reason}`).join('; ')
    const degradedEntries = failed.length
      ? [{ type: 'DEGRADED_ASYNC', base: baseSha, head: headSha, reason, files: failed.flatMap((r) => r.shard.files), ts }]
      : []
    if (!ok.length) {
      appendQueue(queueFile, degradedEntries)
      return done({ verdict: 'DEGRADED_ASYNC', reason, findings: [], overrides, shards: shards.length })
    }
    const applied = applyOverrides(mergeShardFindings(ok.map((r) => r.parsed.findings)), overrides)
    const usedOverrides = overrides.filter((o) => applied.findings.some((f) => f.overridden && f.ruleId === o.ruleId))
    appendQueue(queueFile, [
      ...degradedEntries,
      ...applied.findings.filter((f) => f.severity === 'P1' && !f.overridden).map((f) => ({ type: 'P1_FINDING', base: baseSha, head: headSha, ...f, ts })),
      ...applied.findings.filter((f) => f.overridden).map((f) => ({ type: 'OVERRIDE', base: baseSha, head: headSha, ...f, ts })),
    ])
    const reviewerVerdict = ok.some((r) => r.parsed.reviewerVerdict === 'BLOCK') ? 'BLOCK' : 'PASS'
    // A partially failed review still BLOCKs on a confirmed P0; otherwise the unreviewed shards degrade it.
    const verdict = failed.length && applied.verdict !== 'BLOCK' ? 'DEGRADED_ASYNC' : applied.verdict
    return done({
      verdict,
      ...(failed.length ? { reason } : {}),
      reviewerVerdict,
      findings: applied.findings,
      blocking: applied.blocking,
      overrides: usedOverrides,
      shards: shards.length,
    })
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

export function parseArgs(argv) {
  const o = { base: '', head: 'HEAD', cwd: process.cwd(), timeoutSec: DEFAULT_TIMEOUT_SEC, queueFile: '', json: false, help: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const [flag, inline] = a.startsWith('--') && a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined]
    const val = () => { const v = inline ?? argv[++i]; if (!v || (inline === undefined && v.startsWith('--'))) throw new Error(`${flag} requires a value`); return v }
    if (flag === '-h' || flag === '--help') o.help = true
    else if (flag === '--base') o.base = val()
    else if (flag === '--head') o.head = val()
    else if (flag === '--cwd') o.cwd = resolve(val())
    else if (flag === '--queue-file') o.queueFile = resolve(val())
    else if (flag === '--timeout-sec') {
      o.timeoutSec = Number(val())
      if (!Number.isFinite(o.timeoutSec) || o.timeoutSec <= 0) throw new Error('--timeout-sec must be a positive number')
    } else if (flag === '--json') o.json = true
    else throw new Error(`unknown argument: ${a}`)
  }
  if (!o.help && !o.base) throw new Error('--base <sha> is required')
  return o
}

export function formatText(r) {
  const status = `${r.verdict}${r.skipped ? ` (skipped: ${r.reason})` : r.reason ? ` (${r.reason})` : ''}`
  const range = `${r.base.slice(0, 8)}..${r.head.slice(0, 8)}`
  const shardNote = r.shards > 1 ? ` shards=${r.shards}` : ''
  const head = `opus-diff-review: ${status} ${range} files=${r.files.length}${shardNote} in ${(r.elapsedMs / 1000).toFixed(1)}s`
  const lines = r.findings.map((f) => `  ${f.overridden ? 'OVERRIDDEN ' : ''}${f.severity} ${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''} — ${f.proof}`)
  return `${[head, ...lines].join('\n')}\n`
}

async function main(argv) {
  let o
  try { o = parseArgs(argv) } catch (e) { process.stderr.write(`opus-diff-review: ${e.message}\n${USAGE}`); return 2 }
  if (o.help) { process.stdout.write(USAGE); return 0 }
  let r
  try { r = await runReview({ base: o.base, head: o.head, cwd: o.cwd, timeoutSec: o.timeoutSec, queueFile: o.queueFile || defaultQueueFile() }) } catch (e) {
    process.stderr.write(`opus-diff-review: ${e.message}\n`)
    return 2
  }
  process.stdout.write(o.json ? `${JSON.stringify(r)}\n` : formatText(r))
  return r.verdict === 'BLOCK' ? 1 : 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`opus-diff-review: fatal: ${err?.message ?? err}\n`)
    process.exitCode = 2
  })
}
