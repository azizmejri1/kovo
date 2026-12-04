#!/usr/bin/env node
/**
 * Tier 1 pre-merge 8-Rule Claude Opus Architecture & Seam Gate.
 *
 * Reviews `<base>..<head>` with a pinned, read-only Claude Opus session (caller-tracing prompt, strict
 * JSON verdict). Runs IN PARALLEL with the merge gate from scripts/merge-batch.mjs, so it adds ~0s
 * wall-clock. Never deadlocks: a timeout, crash, model downgrade, or malformed output degrades to
 * `DEGRADED_ASYNC` (exit 0) and is logged to the review queue for Tier 2 async post-merge review.
 *
 * Usage: node scripts/opus-diff-review.mjs --base <sha> [--head HEAD] [--cwd <dir>] [--timeout-sec 90]
 *          [--queue-file <path>] [--json]
 * Env:   KOVO_OPUS_REVIEW_CMD     hermetic stub run via `bash -c` instead of `claude` (gets
 *                                KOVO_REVIEW_PROMPT_FILE / KOVO_REVIEW_BASE / KOVO_REVIEW_HEAD)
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

export const DEFAULT_TIMEOUT_SEC = 90
export const REVIEW_MODEL = DEFAULT_EXPECTED_MODEL
export const RULE_IDS = Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
/** R8 (layer / god-file creep) is advisory: always P1, never blocks a merge. */
export const ADVISORY_RULES = Object.freeze(['R8'])
/** Bounded audit history kept in the queue file. */
export const QUEUE_MAX_ENTRIES = 500
/** Inline diff ceiling in the prompt; beyond it the reviewer is told which files to Read itself. */
export const MAX_PROMPT_DIFF_BYTES = 300_000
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

export function buildPrompt({ base, head, files, diff, truncatedFiles = [] }) {
  return `You are the Kovo pre-merge Architecture & Seam Gate (defensive security scanner codebase).
Review ONLY the production diff below (${base}..${head}). Report real architecture/seam defects; ZERO style
nitpicks, naming opinions, or speculative concerns. For every candidate finding, use Read/Grep/Glob in this
checkout to TRACE CALLERS in src/ and worker/ and confirm it before reporting. Never quote raw probe/exploit
strings in proofs; refer to them by class.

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

Changed production files:
${files.map((f) => `- ${f}`).join('\n')}
${truncatedFiles.length ? `\nDiff omitted for size (Read these files yourself):\n${truncatedFiles.map((f) => `- ${f}`).join('\n')}\n` : ''}
Diff:
${diff}
`
}

/** Per-file diff, bounded by MAX_PROMPT_DIFF_BYTES; overflow files are listed for the reviewer to Read. */
export function collectDiff(cwd, base, head, files) {
  const parts = []
  const truncatedFiles = []
  let bytes = 0
  for (const f of files) {
    const d = git(cwd, ['diff', '--no-color', '--no-renames', '-U5', base, head, '--', f])
    if (bytes + d.length > MAX_PROMPT_DIFF_BYTES) { truncatedFiles.push(f); continue }
    bytes += d.length
    parts.push(d)
  }
  return { diff: parts.join(''), truncatedFiles }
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

/** Downgrade overridden rule findings; BLOCK iff an un-overridden P0 remains. */
export function applyOverrides(findings, overrides) {
  const ruled = new Map(overrides.map((o) => [o.ruleId, o]))
  const out = findings.map((f) => (ruled.has(f.ruleId) ? { ...f, overridden: true, overrideReason: ruled.get(f.ruleId).reason } : { ...f, overridden: false }))
  const blocking = out.filter((f) => f.severity === 'P0' && !f.overridden)
  return { verdict: blocking.length ? 'BLOCK' : 'PASS', findings: out, blocking }
}

function sleepMs(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms) }

/** Append entries to the queue file under a short O_EXCL lock; atomic rename; keep the last QUEUE_MAX_ENTRIES. */
export function appendQueue(queueFile, entries) {
  if (!entries.length) return
  const lock = `${queueFile}.lock`
  const deadline = Date.now() + QUEUE_LOCK_WAIT_MS
  let fd = -1
  mkdirSync(dirname(queueFile), { recursive: true, mode: 0o700 })
  while (fd < 0) {
    try { fd = openSync(lock, 'wx') } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      try { if (Date.now() - statSync(lock).mtimeMs > QUEUE_LOCK_STALE_MS) rmSync(lock, { force: true }) } catch { /* lock released concurrently; retry */ }
      if (Date.now() > deadline) { process.stderr.write(`opus-diff-review: queue lock busy (${lock}); writing unlocked\n`); break }
      sleepMs(25)
    }
  }
  try {
    let prior = []
    let raw = ''
    try { raw = readFileSync(queueFile, 'utf8') } catch (err) { if (err?.code !== 'ENOENT') throw err }
    if (raw.trim()) {
      try { prior = JSON.parse(raw).entries } catch (err) { process.stderr.write(`opus-diff-review: queue file unreadable (${err.message}); starting a fresh history\n`) }
    }
    const all = [...(Array.isArray(prior) ? prior : []), ...entries].slice(-QUEUE_MAX_ENTRIES)
    writeFileAtomic(queueFile, `${JSON.stringify({ version: 1, entries: all }, null, 2)}\n`)
  } finally {
    if (fd >= 0) { closeSync(fd); rmSync(lock, { force: true }) }
  }
}

/** Run the reviewer (claude or the KOVO_OPUS_REVIEW_CMD stub) with a hard timeout that kills the process group. */
export function runReviewer({ cwd, prompt, promptFile, base, head, timeoutSec, env = process.env }) {
  const stub = env.KOVO_OPUS_REVIEW_CMD || ''
  const childEnv = { ...env, ...CLAUDE_KILL_SWITCH_ENV, KOVO_REVIEW_PROMPT_FILE: promptFile, KOVO_REVIEW_BASE: base, KOVO_REVIEW_HEAD: head }
  const [cmd, args] = stub
    ? ['bash', ['-c', stub]]
    : ['claude', ['-p', '--safe-mode', '--tools', REVIEW_TOOLS, '--no-session-persistence', '--model', REVIEW_MODEL, '--output-format', 'json']]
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
    const promptFile = join(tmp, 'prompt.md')
    const prompt = buildPrompt({ base: baseSha, head: headSha, files, ...collectDiff(cwd, baseSha, headSha, files) })
    writeFileSync(promptFile, prompt, { mode: 0o600 })
    const rr = await runReviewer({ cwd, prompt, promptFile, base: baseSha, head: headSha, timeoutSec, env })
    let parsed = null
    let reason = rr.ok ? '' : rr.reason
    if (rr.ok) { try { parsed = parseReviewOutput(rr.stdout, { cwd }) } catch (err) { reason = `malformed reviewer output: ${err.message}` } }
    if (!parsed) {
      appendQueue(queueFile, [{ type: 'DEGRADED_ASYNC', base: baseSha, head: headSha, reason, files, ts }])
      return done({ verdict: 'DEGRADED_ASYNC', reason, findings: [], overrides })
    }
    const applied = applyOverrides(parsed.findings, overrides)
    const usedOverrides = overrides.filter((o) => applied.findings.some((f) => f.overridden && f.ruleId === o.ruleId))
    appendQueue(queueFile, [
      ...applied.findings.filter((f) => f.severity === 'P1' && !f.overridden).map((f) => ({ type: 'P1_FINDING', base: baseSha, head: headSha, ...f, ts })),
      ...applied.findings.filter((f) => f.overridden).map((f) => ({ type: 'OVERRIDE', base: baseSha, head: headSha, ...f, ts })),
    ])
    return done({ verdict: applied.verdict, reviewerVerdict: parsed.reviewerVerdict, findings: applied.findings, blocking: applied.blocking, overrides: usedOverrides })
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
  const head = `opus-diff-review: ${r.verdict}${r.skipped ? ` (skipped: ${r.reason})` : r.reason ? ` (${r.reason})` : ''} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)} files=${r.files.length} in ${(r.elapsedMs / 1000).toFixed(1)}s`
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
