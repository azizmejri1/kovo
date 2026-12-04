#!/usr/bin/env node
/**
 * Autonomous Red-Blue Kernel Review Loop (independent kernel review lane, AGENTS.md "Independent kernel review lane").
 *
 * Drives a confirmation-kernel branch from "author done" to "independently approved" without coordinator turns:
 *
 *   0. Pre-R1 fuzz gate: `node --test <fuzz-test>` ($0 LLM, ~1s, default `tests/kernel-adversarial-fuzz.test.ts`) in
 *      the worktree. A red fuzzer dispatches an Author Opus fix (`dispatch-worker.mjs --tier standard`) BEFORE any
 *      review round is spent (re-checked before every round; bounded by `--max-fuzz-fixes`).
 *   1. Round N: a FRESH independent Reviewer Opus session (`dispatch-worker.mjs --tier standard --mode implement`;
 *      every dispatch is a new `claude -p` session that never saw the author's context) audits `git diff <base>..HEAD`
 *      against the touched oracles' fail-closed invariants and writes a structured verdict file (outside the repo):
 *        - APPROVED: it authored `tests/parity/corpus/<bypass-id>.json` (`expected.confirmed: false`, `side: "fp"`)
 *          and committed it with `Reviewed-by: <reviewer-model> <bypass-id>`. The loop then independently verifies:
 *          the corpus case, the trailer, that the reviewer's commits touch ONLY parity-corpus files,
 *          a clean tree, `node scripts/check-kernel-review.ts --base <base>`, and
 *          `bash scripts/worker-gate.sh --preflight`. All green -> exit 0.
 *        - REJECTED: structured findings (file / line / invariant / probe class / summary). The loop SANITIZES them
 *          (zero raw probe strings: quoted/backticked spans and payload-shaped tokens are redacted) and feeds them to
 *          an Author Opus dispatch on the same worktree, then loops to Round N+1.
 *   2. `dispatch-worker.mjs` exit 42 (`safety_stops` / model-downgrade handoff) stops the loop cleanly with exit 42 and
 *      a concise handoff summary so the coordinator escalates to Gemini Neon on the preserved worktree.
 *
 * Output (token budget): stdout is ONE machine-readable line
 *   `[kernel-redblue] DONE status=<approved|handoff|rejected|exhausted|fuzz_failed|no_verdict|error> exit=<n>
 *    rounds=<N> head=<sha> log=<path>`
 * plus <= 10 summary lines on non-approved outcomes. Progress notes go to stderr; raw step output, prompts, verdict
 * files and a JSONL event log live OUTSIDE the repo (`$KOVO_REDBLUE_LOG_DIR`, default
 * `${KOVO_STATE_DIR:-~/.config/kovo}/redblue-logs/<worktree>-<stamp>/`).
 *
 * Test hooks: `KOVO_REDBLUE_DISPATCH_BIN` replaces `scripts/dispatch-worker.mjs` (same argv; `.mjs/.js/.ts` run via
 * node). Dispatch children also get `KOVO_REDBLUE_ROLE`, `KOVO_REDBLUE_ROUND`, `KOVO_REDBLUE_VERDICT_FILE`.
 * `runRedBlueLoop(options, deps)` takes an injectable `deps.run` for hermetic unit tests.
 *
 * Exit codes: 0 approved, 1 not approved (rejected/exhausted/fuzz_failed/no_verdict/error), 2 usage, 42 handoff.
 */

import { spawn } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const DEFAULT_MAX_ROUNDS = 5
export const MAX_ROUNDS_CAP = 20
export const DEFAULT_MAX_FUZZ_FIXES = 2
export const DEFAULT_FUZZ_TEST = 'tests/kernel-adversarial-fuzz.test.ts'
export const DEFAULT_REVIEWER_MODEL = 'claude-opus-5-5'
export const CORPUS_DIR = 'tests/parity/corpus'
/** Files an independent reviewer may commit (bypass corpus + the parity ratchet it may have to prune). */
export const REVIEWER_WRITABLE_RE = /^tests\/(?:parity\/|path-parity\.test\.ts$)/
export const BYPASS_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$/
export const MAX_FINDINGS = 8
export const MAX_FINDING_CHARS = 300
export const OUTPUT_TAIL_BYTES = 64 * 1024
export const SUMMARY_MAX_LINES = 10
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const DONE_PREFIX = '[kernel-redblue] DONE'

export const USAGE = `Usage: node scripts/kernel-redblue-loop.mjs --worktree <dir> --base <ref> --bypass-id <id> [options]

Autonomous red-blue review loop for confirmation-kernel branches: Pre-R1 fuzz gate, then up to
--max-rounds fresh independent Reviewer Opus rounds; REJECTED findings (sanitized) feed an Author Opus fix.

Options:
  --worktree <dir>        Kernel branch worktree (required).
  --base <ref>            Review base ref; the reviewer audits git diff <base>..HEAD (required).
  --bypass-id <id>        Parity corpus case id the reviewer must author (tests/parity/corpus/<id>.json).
  --max-rounds <n>        Review rounds (default ${DEFAULT_MAX_ROUNDS}, max ${MAX_ROUNDS_CAP}).
  --fuzz-test <path>      Pre-R1 fuzz suite, run as node --test <path> in the worktree
                          (default ${DEFAULT_FUZZ_TEST}).
  --max-fuzz-fixes <n>    Author fix attempts for a red fuzz gate before giving up (default ${DEFAULT_MAX_FUZZ_FIXES}).
  --reviewer-model <id>   Concrete reviewer model id for the Reviewed-by trailer (default ${DEFAULT_REVIEWER_MODEL}).
  --log-dir <dir>         Loop log directory (must be outside the worktree).
  --dry-run               Print the JSON plan; spawn nothing, write nothing.
  -h, --help              Show this help.

Env: KOVO_REDBLUE_DISPATCH_BIN (dispatch-worker replacement / test mock), KOVO_REDBLUE_LOG_DIR,
KOVO_STATE_DIR (default ~/.config/kovo).
Exit codes: 0 approved, 1 not approved, ${USAGE_EXIT_CODE} usage error, ${HANDOFF_EXIT_CODE} dispatch-worker handoff (escalate to Gemini Neon).
`

export class RedBlueUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'RedBlueUsageError'
  }
}

const VALUE_FLAGS = new Map([
  ['--worktree', 'worktree'], ['--base', 'base'], ['--bypass-id', 'bypassId'], ['--max-rounds', 'maxRounds'],
  ['--fuzz-test', 'fuzzTest'], ['--max-fuzz-fixes', 'maxFuzzFixes'], ['--reviewer-model', 'reviewerModel'], ['--log-dir', 'logDir'],
])

function parseIntFlag(flag, raw, min, max) {
  if (!/^\d+$/.test(String(raw))) throw new RedBlueUsageError(`${flag} must be an integer, got "${raw}"`)
  const n = Number(raw)
  if (n < min || n > max) throw new RedBlueUsageError(`${flag} must be between ${min} and ${max}, got ${n}`)
  return n
}

/** Parse + validate CLI argv (without node/script). Pure: never touches the filesystem. */
export function parseArgs(argv) {
  const opts = {
    worktree: undefined, base: undefined, bypassId: undefined, maxRounds: DEFAULT_MAX_ROUNDS, fuzzTest: DEFAULT_FUZZ_TEST,
    maxFuzzFixes: DEFAULT_MAX_FUZZ_FIXES, reviewerModel: DEFAULT_REVIEWER_MODEL, logDir: undefined, dryRun: false, help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') { opts.help = true; continue }
    if (raw === '--dry-run') { opts.dryRun = true; continue }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = VALUE_FLAGS.get(flag)
    if (!key) throw new RedBlueUsageError(raw.startsWith('-') ? `unknown option ${flag}` : `unexpected positional argument "${raw}"`)
    const value = eq > 0 ? raw.slice(eq + 1) : argv[++i]
    if (value === undefined || value === '' || (eq < 0 && value.startsWith('--'))) throw new RedBlueUsageError(`${flag} requires a value`)
    opts[key] = value
  }
  if (opts.help) return opts
  for (const [flag, key] of [['--worktree', 'worktree'], ['--base', 'base'], ['--bypass-id', 'bypassId']]) {
    if (!opts[key]) throw new RedBlueUsageError(`${flag} is required`)
  }
  if (opts.base.startsWith('-')) throw new RedBlueUsageError(`--base must be a git ref, got "${opts.base}"`)
  if (!BYPASS_ID_RE.test(opts.bypassId)) throw new RedBlueUsageError(`--bypass-id must match ${BYPASS_ID_RE} (file-name safe), got "${opts.bypassId}"`)
  if (!/^[a-z][a-z0-9.-]*\d[a-z0-9.-]*$/i.test(opts.reviewerModel)) {
    throw new RedBlueUsageError(`--reviewer-model must be a concrete versioned model id (e.g. ${DEFAULT_REVIEWER_MODEL}), got "${opts.reviewerModel}"`)
  }
  opts.maxRounds = parseIntFlag('--max-rounds', opts.maxRounds, 1, MAX_ROUNDS_CAP)
  opts.maxFuzzFixes = parseIntFlag('--max-fuzz-fixes', opts.maxFuzzFixes, 0, 10)
  if (isAbsolute(opts.fuzzTest) || opts.fuzzTest.split(/[\\/]/).includes('..')) {
    throw new RedBlueUsageError(`--fuzz-test must be a worktree-relative path, got "${opts.fuzzTest}"`)
  }
  return opts
}

/** `{ worktree, base, bypassId, maxRounds, ..., dryRun }` -> argv, so object callers get the same validation. */
export function optionsToArgv(obj = {}) {
  const argv = []
  for (const [flag, key] of VALUE_FLAGS) if (obj[key] !== undefined && obj[key] !== null) argv.push(flag, String(obj[key]))
  if (obj.dryRun) argv.push('--dry-run')
  if (obj.help) argv.push('--help')
  return argv
}

// ------------------------------------------------------------------------------------------------
// Sanitization: zero raw probe strings ever cross from reviewer to author (or to stdout)
// ------------------------------------------------------------------------------------------------
/** Backticked, double-quoted, and standalone single-quoted spans (apostrophes inside words like "can't" are kept). */
const QUOTED_SPAN_RE = /`[^`]*`|"[^"\n]*"|(?<![A-Za-z0-9])'[^'\n]+'(?![A-Za-z0-9])/g
/** Payload-shaped token: markup/template/shell metacharacters, percent-escapes, traversal, inner `;`, stray quotes. */
const PROBE_TOKEN_RE = /[<>{}$|\\`"]|;(?=\S)|%[0-9a-f]{2}|\.\.[\\/]|(?:^|[^A-Za-z])'|'(?:[^A-Za-z]|$)/i
const REDACTED = '[redacted-probe]'

/** Redact quoted/backticked spans and payload-shaped tokens; collapse whitespace; cap length. */
export function sanitizeText(text, maxChars = MAX_FINDING_CHARS) {
  const words = String(text ?? '').replace(QUOTED_SPAN_RE, ` ${REDACTED} `).split(/\s+/).filter(Boolean)
  const out = []
  for (const w of words) {
    const word = w !== REDACTED && PROBE_TOKEN_RE.test(w) ? REDACTED : w
    if (word === REDACTED && out.at(-1) === REDACTED) continue
    out.push(word)
  }
  const joined = out.join(' ')
  return joined.length > maxChars ? `${joined.slice(0, maxChars - 1)}…` : joined
}

const safePath = (v) => {
  const s = String(v ?? '').trim()
  return /^[\w./@-]{1,200}$/.test(s) && !s.split('/').includes('..') ? s : null
}
const safeSlug = (v, max = 60) => {
  const s = String(v ?? '').trim().toLowerCase()
  return /^[a-z0-9][a-z0-9_.:-]*$/.test(s) ? s.slice(0, max) : null
}

/** One reviewer finding -> allowlisted, sanitized shape (file/line/invariant/probeClass/summary/reproTest). */
export function sanitizeFinding(raw) {
  if (!raw || typeof raw !== 'object') return null
  const line = Number.isInteger(raw.line) && raw.line > 0 ? raw.line : null
  const summary = sanitizeText(raw.summary ?? raw.description ?? '')
  const finding = {
    file: safePath(raw.file), line, invariant: sanitizeText(raw.invariant ?? '', 160) || null,
    probeClass: safeSlug(raw.probeClass ?? raw.probe_class), summary: summary || null, reproTest: safePath(raw.reproTest ?? raw.repro_test),
  }
  return finding.file || finding.summary || finding.invariant ? finding : null
}

export function formatFinding(f, i) {
  const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '(no file)'
  const parts = [`${i + 1}. ${loc}`]
  if (f.probeClass) parts.push(`probe class ${f.probeClass}`)
  if (f.invariant) parts.push(`invariant: ${f.invariant}`)
  if (f.summary) parts.push(f.summary)
  if (f.reproTest) parts.push(`repro test: ${f.reproTest}`)
  return parts.join(' — ')
}

const VERDICT_LINE_RE = /^\s*VERDICT:\s*(APPROVED|REJECTED)\b/im

/**
 * Parse the reviewer verdict: the structured verdict file wins; else a `VERDICT: APPROVED|REJECTED` line in the
 * dispatch summary (bullet lines after it become findings). Returns `null` when no verdict is present (fail closed).
 */
export function parseVerdict({ verdictFileText, stdoutText } = {}) {
  if (verdictFileText && verdictFileText.trim()) {
    let doc
    try { doc = JSON.parse(verdictFileText) } catch { doc = null }
    const verdict = String(doc?.verdict ?? '').trim().toUpperCase()
    if (verdict === 'APPROVED' || verdict === 'REJECTED') {
      const findings = (Array.isArray(doc.findings) ? doc.findings : []).map(sanitizeFinding).filter(Boolean).slice(0, MAX_FINDINGS)
      return { verdict, findings, source: 'verdict_file' }
    }
  }
  const text = String(stdoutText ?? '')
  const m = VERDICT_LINE_RE.exec(text)
  if (!m) return null
  const after = text.slice(m.index + m[0].length).split('\n').slice(1)
  const findings = after.filter((l) => /^\s*(?:[-*]|\d+[.)])\s+/.test(l)).slice(0, MAX_FINDINGS)
    .map((l) => sanitizeFinding({ summary: l.replace(/^\s*(?:[-*]|\d+[.)])\s+/, '') })).filter(Boolean)
  return { verdict: m[1].toUpperCase(), findings, source: 'stdout' }
}

/** `[dispatch-worker] DONE ...` line + optional `handoff: <path> reason=...` line from a dispatch summary. */
export function parseDispatchSummary(text) {
  const lines = String(text ?? '').split('\n')
  const done = lines.find((l) => l.startsWith('[dispatch-worker] DONE')) ?? null
  const handoff = lines.find((l) => l.startsWith('handoff: ')) ?? null
  const status = done ? (/\bstatus=(\S+)/.exec(done)?.[1] ?? null) : null
  return { done, handoff, status }
}

/** Compact, sanitized summary of a red test run: failing test names + first assertion lines (never raw bodies). */
export function summarizeTestFailure(output, maxLines = 12) {
  const keep = []
  for (const line of String(output ?? '').split('\n')) {
    const t = line.trim()
    if (/^(?:✖|not ok)\b/.test(t) && !/failing tests:$/.test(t)) keep.push(t)
    else if (/^(?:AssertionError|Error|TypeError)\b/.test(t) || /^\d+x \S+\//.test(t)) keep.push(t)
    if (keep.length >= maxLines) break
  }
  return [...new Set(keep)].map((l) => sanitizeText(l, 220))
}

// ------------------------------------------------------------------------------------------------
// Prompts
// ------------------------------------------------------------------------------------------------
export function buildReviewerPrompt({ base, bypassId, round, maxRounds, verdictFile, reviewerModel, priorGateFailures = [] }) {
  const corpus = `${CORPUS_DIR}/${bypassId}.json`
  return [
    `You are an INDEPENDENT fresh-session kernel reviewer (round ${round}/${maxRounds}) in the Kovo independent kernel review lane.`,
    'You did not author this diff. Kovo is a defensive web-application security scanner; this is defensive QA of its',
    'confirmation kernel (the code that decides whether a finding is confirmed). Keep every note in defensive verification',
    'terms (control vs. variant, benign canary verification) and never write concrete exploit or test payload strings in',
    'your verdict: name probe classes and anomaly types instead.',
    '',
    '## Task',
    `1. Inspect the raw diff: \`git diff ${base}..HEAD\` (and \`git log ${base}..HEAD\`). For each touched oracle or confirmation`,
    '   file, read its binding spec (module header/JSDoc and any docs or plans it cites) and audit the fail-closed invariants:',
    '   can any benign / clean-twin transcript confirm? Look for adapter-side lossy normalization, ordering/window races,',
    '   attacker-echoed evidence, control/variant binding gaps, and silent fallbacks.',
    '2. Probe suspected bypasses with small throwaway tests OUTSIDE the repo or under a temp dir; run them through the live',
    '   entrypoints, not only the oracle. Fast suites: `node --test tests/kernel-adversarial-fuzz.test.ts tests/kernel-parity-pin.test.ts`.',
    '3. Do NOT edit any src/, scripts/, or non-parity test file. Do not fix the author\'s code.',
    '',
    '## If the diff holds (APPROVED)',
    `- Author ONE rejecting bypass-variant corpus case at \`${corpus}\` (id "${bypassId}", \`"side": "fp"\`,`,
    '  `"expected": { "confirmed": false }`, at least 2 entry points enabled in `paths`, modeled on sibling cases in that dir)',
    '  that encodes the strongest bypass variant you tried. Prove it discriminates (`node --test tests/path-parity.test.ts`).',
    '  You may prune the matching rule from FP_RULE_BACKFILL_RATCHET in tests/path-parity.test.ts if the R3-12 ratchet demands it.',
    `- Commit ONLY those files with the trailer line \`Reviewed-by: ${reviewerModel} ${bypassId}\` (keep audit IDs out of the subject).`,
    `- Verify \`node scripts/check-kernel-review.ts --base ${base}\` passes (it rejects --head).`,
    '',
    '## If you find a bypass or invariant gap (REJECTED)',
    '- Do not commit anything. Describe each gap structurally (file, line, violated invariant, probe class, a one-line',
    '  summary, and optionally the path of the repro test you wrote). No raw payloads.',
    '',
    '## Verdict (REQUIRED)',
    `Write this JSON to \`${verdictFile}\` (outside the repo):`,
    '  {"verdict": "APPROVED" | "REJECTED", "findings": [{"file": "...", "line": 123, "invariant": "...", "probeClass": "...", "summary": "...", "reproTest": "..."}]}',
    'and make the FIRST line of your final message `VERDICT: APPROVED` or `VERDICT: REJECTED`, followed by one bullet per finding.',
    ...(priorGateFailures.length > 0
      ? ['', '## Previous approval failed the loop\'s independent gate', ...priorGateFailures.map((g) => `- ${g}`),
        'Re-audit the current HEAD and fix your corpus case / trailer commit if that was the cause.']
      : []),
    '',
    `VERDICT_FILE: ${verdictFile}`,
  ].join('\n')
}

export function buildAuthorPrompt({ base, round, findings = [], gateFailures = [], fuzzFailure = null, fuzzTest }) {
  const why = fuzzFailure
    ? `The Pre-R1 adversarial fuzz gate (\`node --test ${fuzzTest}\`) is RED before review round ${round}.`
    : findings.length > 0
      ? `An independent reviewer REJECTED round ${round} of this kernel branch.`
      : `The loop's post-approval gate failed after round ${round}.`
  return [
    'You are the Author Opus worker on a Kovo confirmation-kernel branch (defensive security scanner; defensive QA framing,',
    'never write concrete exploit/test payload strings into code comments, commit messages, or summaries).',
    why,
    '',
    ...(findings.length > 0 ? ['## Reviewer findings (sanitized, structural)', ...findings.map(formatFinding), ''] : []),
    ...(fuzzFailure ? ['## Fuzz gate failures', ...fuzzFailure.map((l) => `- ${l}`), ''] : []),
    ...(gateFailures.length > 0 ? ['## Gate failures', ...gateFailures.map((g) => `- ${g}`), ''] : []),
    '## Task',
    '- Fix the failure CLASS fail-closed at the shared primitive (no point patches, no silent fallbacks), and add a fast',
    '  regression test for each finding: the vulnerable shape must still confirm and the bypass shape must reject.',
    `- Validate: targeted \`node --test <touched tests>\`, \`node --test ${fuzzTest}\`,`,
    '  `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, and `bash scripts/worker-gate.sh --preflight`.',
    '- Commit with an `Author-model: claude-opus-5-5` trailer. NEVER add a `Reviewed-by:` trailer and never edit',
    `  ${CORPUS_DIR}/ cases authored by the reviewer: a fresh independent reviewer re-audits \`git diff ${base}..HEAD\` next.`,
  ].join('\n')
}

// ------------------------------------------------------------------------------------------------
// Process + filesystem helpers
// ------------------------------------------------------------------------------------------------
/** Default runner: spawn, tee full output to `logPath`, keep the last OUTPUT_TAIL_BYTES in memory. */
export function runProcess(command, args, { cwd, env = process.env, logPath } = {}) {
  return new Promise((resolvePromise) => {
    let tail = ''
    const keep = (chunk) => {
      const s = String(chunk)
      if (logPath) appendFileSync(logPath, s)
      tail = (tail + s).slice(-OUTPUT_TAIL_BYTES)
    }
    let child
    try {
      child = spawn(command, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      resolvePromise({ code: 127, output: `spawn failed: ${err?.message ?? err}` })
      return
    }
    child.stdout.on('data', keep)
    child.stderr.on('data', keep)
    child.on('error', (err) => resolvePromise({ code: 127, output: `${tail}\nspawn failed: ${err?.message ?? err}` }))
    child.on('close', (code, signal) => resolvePromise({ code: code ?? (signal ? 128 : 1), output: tail }))
  })
}

export function resolveDispatchCommand(env = process.env) {
  const bin = env.KOVO_REDBLUE_DISPATCH_BIN?.trim() || join(SCRIPT_DIR, 'dispatch-worker.mjs')
  return /\.(?:m?js|ts)$/.test(bin) ? { command: process.execPath, prefix: [bin] } : { command: bin, prefix: [] }
}

export function resolveLogDir({ opts, worktree, env = process.env, now = Date.now() }) {
  if (opts.logDir) return resolve(opts.logDir)
  const root = env.KOVO_REDBLUE_LOG_DIR?.trim() || join(env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo'), 'redblue-logs')
  const stamp = new Date(now).toISOString().replace(/[:.]/g, '-')
  return resolve(root, `${basename(worktree).replace(/[^\w.-]+/g, '_')}-${stamp}`)
}

const isInside = (child, parent) => {
  const rel = relative(parent, child)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/** Validate the reviewer-authored corpus case (`expected.confirmed === false`, never a TP case). */
export function checkCorpusCase(worktree, bypassId, readFile = (p) => readFileSync(p, 'utf8')) {
  const rel = `${CORPUS_DIR}/${bypassId}.json`
  let doc
  try { doc = JSON.parse(readFile(join(worktree, rel))) } catch (err) {
    return { ok: false, reason: `${rel} missing or not valid JSON (${err?.code ?? 'parse error'})` }
  }
  if (doc?.expected?.confirmed !== false) return { ok: false, reason: `${rel} must set expected.confirmed=false` }
  if (doc?.side === 'tp') return { ok: false, reason: `${rel} must be a rejecting fp case, not side=tp` }
  if (doc?.id !== undefined && doc.id !== bypassId) return { ok: false, reason: `${rel} id ${String(doc.id).slice(0, 80)} != ${bypassId}` }
  return { ok: true, reason: null }
}

export function buildPlan(opts, { worktree, env = process.env, logDir }) {
  const dispatch = resolveDispatchCommand(env)
  const dispatchArgs = (role) => [...dispatch.prefix, '--tier', 'standard', '--mode', 'implement', '--worktree', worktree,
    '--prompt-file', `<logDir>/${role}-r<N>.prompt.md`, '--log', `<logDir>/${role}-r<N>.dispatch.log`, ...(role === 'review' ? ['--no-preamble'] : [])]
  return {
    tool: 'kernel-redblue-loop', worktree, base: opts.base, bypassId: opts.bypassId, maxRounds: opts.maxRounds,
    maxFuzzFixes: opts.maxFuzzFixes, reviewerModel: opts.reviewerModel, logDir,
    corpusCase: `${CORPUS_DIR}/${opts.bypassId}.json`,
    fuzzGate: { command: process.execPath, args: ['--test', opts.fuzzTest], cwd: worktree },
    reviewer: { command: dispatch.command, args: dispatchArgs('review') },
    author: { command: dispatch.command, args: dispatchArgs('author') },
    approvalGates: [
      `corpus case ${CORPUS_DIR}/${opts.bypassId}.json (expected.confirmed=false)`,
      `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId} trailer in ${opts.base}..HEAD`,
      'reviewer commits touch only tests/parity/** or tests/path-parity.test.ts',
      'clean worktree',
      `node scripts/check-kernel-review.ts --base ${opts.base}`,
      'bash scripts/worker-gate.sh --preflight',
    ],
    exitCodes: { approved: 0, notApproved: 1, usage: USAGE_EXIT_CODE, handoff: HANDOFF_EXIT_CODE },
  }
}

// ------------------------------------------------------------------------------------------------
// The loop
// ------------------------------------------------------------------------------------------------
export function formatDone({ status, exitCode, rounds, head, logPath, lines = [] }) {
  const first = `${DONE_PREFIX} status=${status} exit=${exitCode} rounds=${rounds} head=${head ?? '-'} log=${logPath ?? '-'}`
  return `${[first, ...lines.slice(0, SUMMARY_MAX_LINES)].join('\n')}\n`
}

/**
 * Run the loop. `deps.run(command, args, { cwd, env, logPath })` -> `Promise<{ code, output }>` is injectable for tests;
 * `deps.readFile` / `deps.now` / `deps.stdout` / `deps.stderr` / `deps.env` likewise.
 */
export async function runRedBlueLoop(options, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const run = deps.run ?? runProcess
  const readFile = deps.readFile ?? ((p) => readFileSync(p, 'utf8'))
  const now = deps.now ?? Date.now

  let opts
  let worktree
  try {
    opts = parseArgs(Array.isArray(options) ? options : optionsToArgv(options))
    if (opts.help) { stdout.write(USAGE); return { exitCode: 0, status: 'help' } }
    worktree = resolve(opts.worktree)
    if (!existsSync(worktree) || !statSync(worktree).isDirectory()) throw new RedBlueUsageError(`--worktree ${worktree} is not a directory`)
  } catch (err) {
    if (err instanceof RedBlueUsageError) {
      stderr.write(`[kernel-redblue] error: ${err.message}\n\n${USAGE}`)
      return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: err.message }
    }
    throw err
  }
  const logDir = resolveLogDir({ opts, worktree, env, now: now() })
  if (isInside(logDir, worktree)) {
    stderr.write(`[kernel-redblue] error: log dir ${logDir} must be outside the worktree\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'log dir inside worktree' }
  }
  if (opts.dryRun) {
    const plan = buildPlan(opts, { worktree, env, logDir })
    stdout.write(`${JSON.stringify({ ...plan, fuzzTestExists: existsSync(join(worktree, opts.fuzzTest)) }, null, 2)}\n`)
    return { exitCode: 0, status: 'dry-run', plan }
  }
  if (!existsSync(join(worktree, opts.fuzzTest))) {
    stderr.write(`[kernel-redblue] error: fuzz test ${opts.fuzzTest} not found in ${worktree}\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'fuzz test missing' }
  }

  mkdirSync(logDir, { recursive: true })
  const logPath = join(logDir, 'loop.jsonl')
  const event = (kind, data = {}) => appendFileSync(logPath, `${JSON.stringify({ t: new Date(now()).toISOString(), kind, ...data })}\n`)
  const note = (text) => stderr.write(`[kernel-redblue] ${text}\n`)
  const git = async (args) => (await run('git', args, { cwd: worktree, env })).output.trim()
  const head = async () => (await git(['rev-parse', '--short', 'HEAD'])) || null
  const dispatch = resolveDispatchCommand(env)
  event('start', { worktree, base: opts.base, bypassId: opts.bypassId, maxRounds: opts.maxRounds, fuzzTest: opts.fuzzTest })
  note(`start worktree=${worktree} base=${opts.base} bypass-id=${opts.bypassId} max-rounds=${opts.maxRounds} log=${logPath}`)

  let reviewRounds = 0
  const finish = async (status, exitCode, lines = []) => {
    const sha = await head()
    event('done', { status, exitCode, rounds: reviewRounds, head: sha })
    const text = formatDone({ status, exitCode, rounds: reviewRounds, head: sha, logPath, lines: lines.map((l) => sanitizeText(l, 400)) })
    stdout.write(text)
    return { exitCode, status, rounds: reviewRounds, head: sha, logPath, summary: text }
  }

  /** One dispatch-worker run. Returns `{ code, summary }`; exit 42 / non-zero are handled by the caller. */
  const runDispatch = async (role, round, prompt, extraEnv = {}, tag = `${role}-r${round}`) => {
    const promptFile = join(logDir, `${tag}.prompt.md`)
    writeFileSync(promptFile, prompt)
    const args = [...dispatch.prefix, '--tier', 'standard', '--mode', 'implement', '--worktree', worktree, '--prompt-file', promptFile,
      '--log', join(logDir, `${tag}.dispatch.log`), ...(role === 'review' ? ['--no-preamble'] : [])]
    note(`round ${round}: dispatch ${role === 'review' ? 'independent Reviewer' : 'Author'} Opus`)
    const res = await run(dispatch.command, args, {
      cwd: worktree, logPath: join(logDir, `${tag}.stdout.log`),
      env: { ...env, KOVO_REDBLUE_ROLE: role === 'review' ? 'reviewer' : 'author', KOVO_REDBLUE_ROUND: String(round), ...extraEnv },
    })
    const summary = parseDispatchSummary(res.output)
    event('dispatch', { role, round, code: res.code, status: summary.status })
    return { code: res.code, output: res.output, summary }
  }
  const dispatchOutcome = async (role, round, res) => {
    if (res.code === HANDOFF_EXIT_CODE) {
      return finish('handoff', HANDOFF_EXIT_CODE, [
        `${role} dispatch exited ${HANDOFF_EXIT_CODE} (safety stop / model handoff) in round ${round}; worktree preserved untouched.`,
        `next: coordinator escalates to Gemini Neon (gemini-4-neon-high) on ${worktree}, then re-runs this loop.`,
        ...(res.summary.handoff ? [res.summary.handoff] : []),
      ])
    }
    if (res.code !== 0) {
      return finish('error', res.code === 130 ? 130 : 1, [`${role} dispatch exited ${res.code} in round ${round}`, ...(res.summary.done ? [res.summary.done] : [])])
    }
    return null
  }

  /** Pre-round fuzz gate with bounded Author fix attempts (never spends a review round on a red fuzzer). */
  const fuzzGate = async (round) => {
    for (let attempt = 0; ; attempt++) {
      const res = await run(process.execPath, ['--test', opts.fuzzTest], { cwd: worktree, env, logPath: join(logDir, `fuzz-r${round}-${attempt}.log`) })
      event('fuzz', { round, attempt, code: res.code })
      if (res.code === 0) { note(`round ${round}: fuzz gate green`); return null }
      const failure = summarizeTestFailure(res.output)
      note(`round ${round}: fuzz gate RED (${failure.length} line(s)); ${attempt < opts.maxFuzzFixes ? 'dispatching Author fix' : 'no fix attempts left'}`)
      if (attempt >= opts.maxFuzzFixes) return finish('fuzz_failed', 1, [`fuzz gate ${opts.fuzzTest} still red after ${attempt} author fix attempt(s)`, ...failure])
      const fix = await runDispatch('author', round, buildAuthorPrompt({ base: opts.base, round, fuzzFailure: failure, fuzzTest: opts.fuzzTest }),
        {}, `author-r${round}-fuzzfix${attempt}`)
      const stop = await dispatchOutcome('author', round, fix)
      if (stop) return stop
    }
  }

  /** Independent post-approval verification; returns human-readable failures (empty = approved). */
  const verifyApproval = async (preReviewHead) => {
    const failures = []
    let preflightOnly = true
    const fail = (msg, preflight = false) => { failures.push(msg); if (!preflight) preflightOnly = false }
    const corpus = checkCorpusCase(worktree, opts.bypassId, readFile)
    if (!corpus.ok) fail(corpus.reason)
    const trailer = `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId}`
    const bodies = await git(['log', '--format=%B', `${preReviewHead}..HEAD`])
    if (!bodies.split('\n').some((l) => l.trim() === trailer)) fail(`no reviewer commit in this round carries the trailer ${trailer}`)
    const touched = (await git(['diff', '--name-only', `${preReviewHead}..HEAD`])).split('\n').filter(Boolean)
    const foreign = touched.filter((f) => !REVIEWER_WRITABLE_RE.test(f))
    if (foreign.length > 0) fail(`reviewer commits touched non-parity files (independence breach): ${foreign.slice(0, 5).join(', ')}`)
    const dirty = (await git(['status', '--porcelain', '--untracked-files=no'])).split('\n').filter(Boolean)
    if (dirty.length > 0) fail(`worktree has ${dirty.length} uncommitted tracked change(s)`)
    const review = await run(process.execPath, ['scripts/check-kernel-review.ts', '--base', opts.base], { cwd: worktree, env, logPath: join(logDir, `check-kernel-review-r${reviewRounds}.log`) })
    if (review.code !== 0) fail(`check-kernel-review.ts --base ${opts.base} exited ${review.code}`)
    const preflight = await run('bash', ['scripts/worker-gate.sh', '--preflight'], { cwd: worktree, env, logPath: join(logDir, `preflight-r${reviewRounds}.log`) })
    if (preflight.code !== 0) fail(`worker-gate.sh --preflight exited ${preflight.code}: ${summarizeTestFailure(preflight.output, 4).join(' | ') || 'see log'}`, true)
    event('approval_gates', { round: reviewRounds, failures: failures.length })
    return { failures, preflightOnly: failures.length > 0 && preflightOnly }
  }

  let reviewerNotes = []
  let lastFindings = []
  for (let round = 1; round <= opts.maxRounds; round++) {
    const fuzzStop = await fuzzGate(round)
    if (fuzzStop) return fuzzStop
    reviewRounds = round
    const preReviewHead = (await git(['rev-parse', 'HEAD'])) || 'HEAD'
    const verdictFile = join(logDir, `review-r${round}.verdict.json`)
    const reviewer = await runDispatch('review', round, buildReviewerPrompt({
      base: opts.base, bypassId: opts.bypassId, round, maxRounds: opts.maxRounds, verdictFile, reviewerModel: opts.reviewerModel, priorGateFailures: reviewerNotes,
    }), { KOVO_REDBLUE_VERDICT_FILE: verdictFile })
    const reviewStop = await dispatchOutcome('reviewer', round, reviewer)
    if (reviewStop) return reviewStop
    let verdictFileText = ''
    try { verdictFileText = readFile(verdictFile) } catch { /* fall back to the dispatch summary */ }
    const verdict = parseVerdict({ verdictFileText, stdoutText: reviewer.output })
    event('verdict', { round, verdict: verdict?.verdict ?? null, findings: verdict?.findings.length ?? 0, source: verdict?.source ?? null })
    if (!verdict) return finish('no_verdict', 1, [`round ${round}: reviewer produced no VERDICT (verdict file or VERDICT: line); failing closed`])
    note(`round ${round}: VERDICT ${verdict.verdict} (${verdict.findings.length} finding(s))`)

    let authorPrompt
    if (verdict.verdict === 'APPROVED') {
      const gates = await verifyApproval(preReviewHead)
      if (gates.failures.length === 0) return finish('approved', 0)
      note(`round ${round}: approval failed ${gates.failures.length} independent gate(s)`)
      if (round === opts.maxRounds) return finish('exhausted', 1, [`round ${round} approval failed the independent gate:`, ...gates.failures])
      if (!gates.preflightOnly) { reviewerNotes = gates.failures; continue }
      reviewerNotes = []
      authorPrompt = buildAuthorPrompt({ base: opts.base, round, gateFailures: gates.failures, fuzzTest: opts.fuzzTest })
    } else {
      lastFindings = verdict.findings
      reviewerNotes = []
      if (round === opts.maxRounds) {
        return finish('exhausted', 1, [`REJECTED in final round ${round}/${opts.maxRounds}; findings (sanitized):`, ...lastFindings.map(formatFinding)])
      }
      authorPrompt = buildAuthorPrompt({ base: opts.base, round, findings: lastFindings, fuzzTest: opts.fuzzTest })
    }
    const author = await runDispatch('author', round, authorPrompt)
    const authorStop = await dispatchOutcome('author', round, author)
    if (authorStop) return authorStop
  }
  return finish('exhausted', 1, [`no approval within ${opts.maxRounds} round(s)`, ...lastFindings.map(formatFinding)])
}

async function main() {
  const res = await runRedBlueLoop(process.argv.slice(2))
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[kernel-redblue] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
