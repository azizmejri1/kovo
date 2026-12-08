#!/usr/bin/env node
/**
 * Tier 1 pre-merge 8-Rule Claude Opus Architecture & Seam Gate.
 *
 * Reviews `<base>..<head>` with a pinned, read-only Claude Opus session (caller-tracing prompt, strict
 * JSON verdict). Runs IN PARALLEL with the merge gate from scripts/merge-batch.mjs, so it adds ~0s
 * wall-clock. Never deadlocks: a timeout, crash, model downgrade, or malformed output degrades to
 * `DEGRADED_ASYNC` (exit 0) and is logged to the review queue for Tier 2 async post-merge review.
 *
 * Depth + exhaustiveness: each prompt carries a compact `git diff --stat` plus a `-U2` production diff shard. Shards
 * are subsystem-coherent (<= ~280 KB, scripts/lib/opus-review-cache.mjs): a normal PR is ONE holistic session with
 * full cross-file context; a large PR splits along directory subtrees into a few shards reviewed concurrently, and
 * every shard's findings are merged + deduplicated into ONE verdict, so no changed production file is ever dropped.
 * No turn cap: the reviewer reads callers to prove or falsify every candidate. Each shard has its own 300s
 * no-output stall watchdog (claude `stream-json` frames are the liveness signal) and a 1800s runaway ceiling.
 * P0-free shard verdicts are cached content-addressed (unchanged subsystems skip review next round), and a round
 * that follows a BLOCK re-reviews only the delta diff plus the prior P0 list (stateful delta re-review).
 *
 * Review queue (shared with scripts/wave-post-review.mjs): `{ version: 1, entries: [...], waves: [...] }`. Both
 * tools read, normalize, and preserve BOTH arrays through updateReviewQueue (lock + atomic rename + bounded
 * history); legacy bare arrays and partial objects are normalized, corrupt files are never overwritten.
 *
 * Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>] [--timeout-sec 1800]
 *          [--stall-sec 300] [--queue-file <path>] [--json]
 * Env:   KOVO_OPUS_REVIEW_CMD     hermetic stub run via `bash -c` instead of `claude` (gets
 *                                KOVO_REVIEW_PROMPT_FILE / KOVO_REVIEW_BASE / KOVO_REVIEW_HEAD /
 *                                KOVO_REVIEW_SHARD=<i>/<n>), once per shard
 *        KOVO_REVIEW_QUEUE_FILE   audit queue (default ~/.config/kovo/review-queue.json)
 *        KOVO_OPUS_REVIEW_CACHE_DIR  verdict + delta cache (default ~/.cache/kovo/opus-review; stub runs cache
 *                                only into an explicit dir)
 * Exit:  0 PASS / DEGRADED_ASYNC / skipped, 1 BLOCK (un-overridden P0), 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { CLAUDE_KILL_SWITCH_ENV, DEFAULT_EXPECTED_MODEL, REVIEW_TOOLS, createStreamParser, isExpectedModel } from './dispatch-worker.mjs'
import {
  RUNAWAY_CEILING_SEC, SHARD_DIFF_BYTES, STALL_TIMEOUT_SEC, armReviewWatchdog, cutAtLine, findDeltaState, planDeltaShard, planDiffShards,
  readShardCache, resolveReviewCacheDir, reviewerIdentity, sha256, shardCacheKey, writeDeltaState, writeShardCache,
} from './lib/opus-review-cache.mjs'
import { writeFileAtomic } from './sync-priorities.mjs'

/** Per-shard runaway ceiling (`--timeout-sec`); merge-batch sizes its backstop from it. */
export const DEFAULT_TIMEOUT_SEC = RUNAWAY_CEILING_SEC
/** Per-shard no-output stall watchdog (`--stall-sec`). */
export const DEFAULT_STALL_SEC = STALL_TIMEOUT_SEC
export const REVIEW_MODEL = DEFAULT_EXPECTED_MODEL
export const RULE_IDS = Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
/** R8 (layer / god-file creep) is advisory: always P1, never blocks a merge. */
export const ADVISORY_RULES = Object.freeze(['R8'])
/** Bounded audit history kept in the queue file (`entries` from this gate, `waves` from wave-post-review). */
export const QUEUE_MAX_ENTRIES = 500
export const QUEUE_MAX_WAVES = 200
export const QUEUE_VERSION = 1
/**
 * Inline production-diff ceiling per subsystem review shard. Larger diffs are sharded along directory subtrees; only
 * a single file whose own diff exceeds it is cut at a line boundary into an excerpt with an explicit notice.
 */
export const MAX_PROMPT_DIFF_BYTES = SHARD_DIFF_BYTES
/** Unified-diff context lines for the inline production diff. */
export const PROMPT_DIFF_CONTEXT_LINES = 2
/** `git diff --stat` ceiling in the prompt. */
export const MAX_PROMPT_DIFF_STAT_BYTES = 6 * 1024
/** Raw (non-`stream-json`) reviewer stdout ceiling; stream frames are parsed incrementally and never buffered. */
export const MAX_REVIEW_STDOUT_BYTES = 4 << 20
export const MIN_OVERRIDE_REASON_CHARS = 8
const QUEUE_LOCK_WAIT_MS = 2_000
const QUEUE_LOCK_STALE_MS = 30_000

export const USAGE = `Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>]
         [--timeout-sec ${DEFAULT_TIMEOUT_SEC}] [--stall-sec ${DEFAULT_STALL_SEC}] [--queue-file <path>] [--json]

8-Rule Claude Opus Architecture & Seam Gate over <base>..<head>. Exit 0 PASS / DEGRADED_ASYNC,
1 BLOCK (un-overridden P0 finding), 2 usage error. --timeout-sec is the per-shard runaway ceiling,
--stall-sec the per-shard no-output watchdog. Override a rule with a commit trailer:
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
  priorP0 = [],
  deltaFrom = '',
  deltaFiles = [],
}) {
  const truncated = truncatedFiles.length > 0
  const sharded = shardCount > 1
  return `You are the Kovo pre-merge Architecture & Seam Gate (defensive security scanner codebase).
Review ONLY the production diff below (${base}..${head}). Report real architecture/seam defects; ZERO style
nitpicks, naming opinions, or speculative concerns. Never quote raw probe/exploit strings in proofs; refer to
them by class.

VERIFICATION CONTRACT (full depth, no turn budget):
- Use Read/Grep/Glob as much as you need: read callers, callees and the surrounding module of every symbol the
  diff introduces or changes, and PROVE or FALSIFY each candidate against the code before deciding.
- Report only findings you verified; drop a candidate only after you falsified it.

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
${priorP0.length ? `
PRIOR P0 FINDINGS (an earlier round of this review blocked on these; verify EACH against the current code):
${priorP0.map((f) => `- ${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''}: ${f.proof}`).join('\n')}
Report a prior finding again (same ruleId + file) when it still holds; omit it only when you verified it is fixed.
` : ''}${deltaFrom ? `
DELTA RE-REVIEW: the diff below is ONLY the delta ${deltaFrom}..${head} of this shard (${deltaFiles.length} changed file(s));
the rest of the shard was reviewed last round and was clean apart from the prior findings above. Check every
rule R1-R8 exhaustively against the delta; do not re-audit unchanged code beyond what verifying them needs.
` : ''}${truncated ? `
DIFF EXCERPT: showing ${diffBytes} of ${totalDiffBytes} bytes (per-file cap ${MAX_PROMPT_DIFF_BYTES}). The diff of each file below
alone exceeds the cap and is shown as a leading excerpt; Grep them ONLY for the newly introduced symbols named
in the stat/diff, never Read them whole:
${truncatedFiles.map((f) => `- ${f}`).join('\n')}
` : ''}
${deltaFrom ? `Delta diff ${deltaFrom}..${head}` : 'Production diff'} (-U${PROMPT_DIFF_CONTEXT_LINES}):
${diff}
`
}

/** Review-contract version for the verdict cache: any prompt/contract edit invalidates every cached verdict. */
export const REVIEW_CONTRACT_VERSION = sha256([buildPrompt.toString(), MAX_PROMPT_DIFF_BYTES, REVIEW_MODEL].join('\n')).slice(0, 16)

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

export { planDiffShards }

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

/**
 * Read-only, pinned-model `claude --print` argv for the reviewer. No turn cap: liveness comes from the
 * `stream-json` frames (partial messages included) that feed the stall watchdog.
 */
export function claudeReviewArgs() {
  return [
    '-p', '--safe-mode', '--tools', REVIEW_TOOLS, '--no-session-persistence', '--model', REVIEW_MODEL,
    '--output-format', 'stream-json', '--verbose', '--include-partial-messages',
  ]
}

/**
 * Run the reviewer (claude or the KOVO_OPUS_REVIEW_CMD stub) under the per-shard watchdog: `stallSec` without any
 * stdout/stderr output, or `ceilingSec` in total, kills the process group. `stream-json` frames are inspected live
 * (pinned model, error / refusal results) and the final `result` text is returned; a stub's plain stdout is
 * returned as-is.
 */
export function runReviewer({
  cwd, prompt, promptFile, base, head, stallSec = DEFAULT_STALL_SEC, ceilingSec = DEFAULT_TIMEOUT_SEC, env = process.env, shard = '1/1',
}) {
  const stub = env.KOVO_OPUS_REVIEW_CMD || ''
  const childEnv = {
    ...env,
    ...CLAUDE_KILL_SWITCH_ENV,
    KOVO_REVIEW_PROMPT_FILE: promptFile,
    KOVO_REVIEW_BASE: base,
    KOVO_REVIEW_HEAD: head,
    KOVO_REVIEW_SHARD: shard,
  }
  const [cmd, args] = stub ? ['bash', ['-c', stub]] : ['claude', claudeReviewArgs()]
  return new Promise((done) => {
    let settled = false
    let out = ''
    let overflow = false
    let watchdog = null
    const stream = createStreamParser(REVIEW_MODEL)
    const finish = (r) => { if (!settled) { settled = true; watchdog?.clear(); done(r) } }
    const child = spawn(cmd, args, { cwd, env: childEnv, stdio: ['pipe', 'pipe', 'pipe'], detached: true })
    watchdog = armReviewWatchdog({ child, stallSec, ceilingSec, onTimeout: (reason) => finish({ ok: false, reason }) })
    child.stdout.on('data', (c) => {
      watchdog.touch()
      stream.push(c)
      if (out.length + c.length > MAX_REVIEW_STDOUT_BYTES) overflow = true
      else out += c
    })
    child.stderr.on('data', () => watchdog.touch())
    child.stdin.on('error', () => { /* reviewer stub that never reads stdin: EPIPE is expected */ })
    child.on('error', (err) => finish({ ok: false, reason: `spawn-error: ${err.code || err.message}` }))
    child.on('close', (code, signal) => {
      const violation = stream.end()
      const { sawResult, resultText } = stream.state
      if (code !== 0) finish({ ok: false, reason: `reviewer exit ${code ?? signal}${violation ? ` (${violation.reason})` : ''}` })
      else if (violation) finish({ ok: false, reason: `reviewer stream violation: ${violation.reason}` })
      else if (sawResult && typeof resultText === 'string') finish({ ok: true, stdout: resultText })
      else if (sawResult) finish({ ok: false, reason: 'reviewer result frame has no text' })
      else if (overflow) finish({ ok: false, reason: `reviewer stdout exceeded ${MAX_REVIEW_STDOUT_BYTES} bytes` })
      else finish({ ok: true, stdout: out })
    })
    child.stdin.end(prompt)
  })
}

/** `git merge-base --is-ancestor a b`; an unknown / pruned commit is "not an ancestor" (full review), with a note. */
function isAncestor(cwd, a, b) {
  const r = spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd, encoding: 'utf8' })
  if (r.status === 0 || r.status === 1) return r.status === 0
  process.stderr.write(`opus-diff-review: ancestry check ${a.slice(0, 8)}..${b.slice(0, 8)} failed (${r.status}); full review\n`)
  return false
}

/**
 * Review one shard: content-addressed cache hit, else delta re-review (prior P0s + delta diff) when a prior BLOCK
 * of this lineage exists, else a full shard review. Returns `{ shard, label, parsed, reason, source }`.
 */
async function reviewShard({ shard, i, shardCount, ctx }) {
  const { cwd, baseSha, headSha, files, diffStat, tmp, cacheDir, contract, delta, stallSec, timeoutSec, env } = ctx
  const label = `${i + 1}/${shardCount}`
  const key = shardCacheKey({ fileDiffs: shard.fileDiffs, ...contract })
  const cached = readShardCache(cacheDir, key)
  if (cached) return { shard, label, parsed: cached, reason: '', source: 'cache' }
  const plan = delta ? planDeltaShard({ shard, delta, deltaFileDiffs: collectFileDiffs(cwd, delta.priorHead, headSha, shard.files) }) : null
  if (plan?.reuse) return { shard, label, parsed: plan.reuse, reason: '', source: 'delta-unchanged' }
  const useDelta = Boolean(plan) && plan.diffBytes <= MAX_PROMPT_DIFF_BYTES
  const promptFile = join(tmp, `prompt-${i + 1}.md`)
  const prompt = buildPrompt({
    base: baseSha,
    head: headSha,
    allFiles: files,
    diffStat,
    shardIndex: i + 1,
    shardCount,
    ...shard,
    priorP0: plan?.priorP0 ?? [],
    ...(useDelta ? { diff: plan.diff, diffBytes: plan.diffBytes, totalDiffBytes: plan.diffBytes, truncatedFiles: [] } : {}),
    ...(useDelta ? { deltaFrom: delta.priorHead, deltaFiles: plan.deltaFiles } : {}),
  })
  writeFileSync(promptFile, prompt, { mode: 0o600 })
  const rr = await runReviewer({
    cwd, prompt, promptFile, base: baseSha, head: headSha, stallSec, ceilingSec: timeoutSec, env, shard: label,
  })
  if (!rr.ok) return { shard, label, parsed: null, reason: rr.reason, source: 'review' }
  let parsed
  try {
    parsed = parseReviewOutput(rr.stdout, { cwd })
  } catch (err) {
    return { shard, label, parsed: null, reason: `malformed reviewer output: ${err.message}`, source: 'review' }
  }
  // A P0-free verdict (full or delta) means the whole shard content is clean: reusable next round.
  writeShardCache(cacheDir, key, { parsed, files: shard.files })
  return { shard, label, parsed, reason: '', source: useDelta ? 'delta' : 'review' }
}

/** Full review over base..head. Never throws for reviewer failures (those degrade); git/usage errors do throw. */
export async function runReview({
  base, head = 'HEAD', cwd = process.cwd(), timeoutSec = DEFAULT_TIMEOUT_SEC, stallSec = DEFAULT_STALL_SEC, queueFile = defaultQueueFile(),
  env = process.env, now = Date.now,
}) {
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
    const cacheDir = resolveReviewCacheDir(env)
    const contract = { reviewer: reviewerIdentity(env, REVIEW_MODEL), contractVersion: REVIEW_CONTRACT_VERSION }
    const delta = findDeltaState(cacheDir, { base: baseSha, head: headSha, ...contract, isAncestor: (a, b) => isAncestor(cwd, a, b) })
    const shards = collectDiffShards(cwd, baseSha, headSha, files)
    const diffStat = collectDiffStat(cwd, baseSha, headSha)
    const ctx = { cwd, baseSha, headSha, files, diffStat, tmp, cacheDir, contract, delta, stallSec, timeoutSec, env }
    // Every shard starts at once with its own watchdog: no shared deadline, no unstarted shard.
    const results = await Promise.all(shards.map((shard, i) => reviewShard({ shard, i, shardCount: shards.length, ctx })))
    const ok = results.filter((r) => r.parsed)
    const failed = results.filter((r) => !r.parsed)
    const stats = {
      shards: shards.length,
      cachedShards: results.filter((r) => r.source === 'cache').length,
      ...(delta ? { deltaFrom: delta.priorHead } : {}),
    }
    const reason =
      shards.length === 1
        ? failed.map((r) => r.reason).join('')
        : failed.map((r) => `shard ${r.label} (${r.shard.files.join(', ')}): ${r.reason}`).join('; ')
    const degradedEntries = failed.length
      ? [{ type: 'DEGRADED_ASYNC', base: baseSha, head: headSha, reason, files: failed.flatMap((r) => r.shard.files), ts }]
      : []
    if (!ok.length) {
      appendQueue(queueFile, degradedEntries)
      return done({ verdict: 'DEGRADED_ASYNC', reason, findings: [], overrides, ...stats })
    }
    const applied = applyOverrides(mergeShardFindings(ok.map((r) => r.parsed.findings)), overrides)
    const usedOverrides = overrides.filter((o) => applied.findings.some((f) => f.overridden && f.ruleId === o.ruleId))
    appendQueue(queueFile, [
      ...degradedEntries,
      ...applied.findings.filter((f) => f.severity === 'P1' && !f.overridden).map((f) => ({ type: 'P1_FINDING', base: baseSha, head: headSha, ...f, ts })),
      ...applied.findings.filter((f) => f.overridden).map((f) => ({ type: 'OVERRIDE', base: baseSha, head: headSha, ...f, ts })),
    ])
    // Only a COMPLETE review anchors the next round's delta re-review (a failed shard was never reviewed).
    if (!failed.length) {
      writeDeltaState(cacheDir, { base: baseSha, head: headSha, ...contract, p0: applied.blocking, findings: applied.findings })
    }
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
      ...stats,
    })
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

export function parseArgs(argv) {
  const o = {
    base: '', head: 'HEAD', cwd: process.cwd(), timeoutSec: DEFAULT_TIMEOUT_SEC, stallSec: DEFAULT_STALL_SEC,
    queueFile: '', json: false, help: false,
  }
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
    } else if (flag === '--stall-sec') {
      o.stallSec = Number(val())
      if (!Number.isFinite(o.stallSec) || o.stallSec <= 0) throw new Error('--stall-sec must be a positive number')
    } else if (flag === '--json') o.json = true
    else throw new Error(`unknown argument: ${a}`)
  }
  if (!o.help && !o.base) throw new Error('--base <sha> is required')
  return o
}

export function formatText(r) {
  const status = `${r.verdict}${r.skipped ? ` (skipped: ${r.reason})` : r.reason ? ` (${r.reason})` : ''}`
  const range = `${r.base.slice(0, 8)}..${r.head.slice(0, 8)}`
  const shardNote = `${r.shards > 1 ? ` shards=${r.shards}` : ''}${r.cachedShards ? ` cached=${r.cachedShards}` : ''}`
  const deltaNote = r.deltaFrom ? ` delta-from=${r.deltaFrom.slice(0, 8)}` : ''
  const head = `opus-diff-review: ${status} ${range} files=${r.files.length}${shardNote}${deltaNote} in ${(r.elapsedMs / 1000).toFixed(1)}s`
  const lines = r.findings.map((f) => `  ${f.overridden ? 'OVERRIDDEN ' : ''}${f.severity} ${f.ruleId} ${f.file}${f.line ? `:${f.line}` : ''} — ${f.proof}`)
  return `${[head, ...lines].join('\n')}\n`
}

async function main(argv) {
  let o
  try { o = parseArgs(argv) } catch (e) { process.stderr.write(`opus-diff-review: ${e.message}\n${USAGE}`); return 2 }
  if (o.help) { process.stdout.write(USAGE); return 0 }
  let r
  const { base, head, cwd, timeoutSec, stallSec } = o
  try { r = await runReview({ base, head, cwd, timeoutSec, stallSec, queueFile: o.queueFile || defaultQueueFile() }) } catch (e) {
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
