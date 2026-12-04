#!/usr/bin/env node
/**
 * wave-post-review: Tier 2 NON-BLOCKING async post-merge wave audit over `<base>..<head>`.
 *
 * Dispatches a 2-seat read-only batch (`--mode research --pool auto`) through scripts/kovo-dispatch.mjs:
 *   - opus  — Cross-File Seam & Invariant Auditor: traces every new export/tool/option/return field across
 *             the untouched production entrypoints against rules R1..R8.
 *   - fable — Architecture, Dual-Path & Multi-Stream Omission Auditor (independent model family).
 * Both seats answer strict JSON `{ findings: [{ severity, ruleId, file, line, edge, proof }] }`. Findings are
 * merged + deduplicated by `(ruleId, file, floor(line / 5))` (`corroboratedBy` lists every seat that flagged the
 * same location), appended atomically to the review queue (bounded history), and — with `--dispatch-fix` —
 * open non-kernel P0s become one Opus fix stream (`kovo-dispatch.mjs --pool auto --auto-merge`). Findings in
 * confirmation-kernel files (scripts/kernel-manifest.json) are tagged NEEDS_R305_LANE and never auto-dispatched.
 *
 * Hermetic seam: KOVO_WAVE_REVIEW_DISPATCH_CMD replaces `node scripts/kovo-dispatch.mjs` (run via `sh -c`).
 * Exit: 0 clean / queued / dry-run; 1 invalid args or crash. Never blocks a merge.
 */

import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { extractFinalResult, parseJobLog } from './kovo-dispatch.mjs'

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
export const SEATS = Object.freeze(['opus', 'fable'])
export const SEVERITIES = Object.freeze(['P0', 'P1'])
export const RULES = Object.freeze({
  R1: 'Hollow Wiring: a new export/tool/option/return field that no production entrypoint consumes (tests-only reachability).',
  R2: 'Semantic Regex: regex/string matching infers semantics (vuln class, role, success) where structured host data exists.',
  R3: 'Arbitrary Caps: hardcoded micro-caps outside src/server/run-safety-budgets.ts or caps without truncation telemetry.',
  R4: 'Target-App Heuristics: per-app / benchmark-specific names, paths, or fixture knowledge in product code.',
  R5: 'Pipeline Feature Flags / Dual Paths: a flag-gated new path that leaves the legacy path live, or two mechanisms doing one job.',
  R6: 'Mode Parity / Silent Fallbacks: agentic vs --no-llm seam drops, catch {} erasure, unintended deterministic fallback.',
  R7: 'State/Cache/Budget Leaks: per-run state in module globals, unbounded or cross-run caches, budgets never reset.',
  R8: 'Layer Creep: kernel/verifier decisions leaking into prompts/planners, or product capability landing in harness-only scripts.',
})
export const ENTRYPOINTS = Object.freeze([
  'src/cli.ts',
  'src/server/execution.ts',
  'src/server/engine/live-turn-driver.ts',
  'src/server/engine/option7-coordinator.ts',
  'src/server/discovery/providers/phase0-recon.ts',
  'src/server/orchestration/v9-cutover-helper.ts',
])
export const NEEDS_R305_LANE = 'NEEDS_R305_LANE'
export const MAX_QUEUE_ENTRIES = 500
export const MAX_FINDINGS_PER_WAVE = 200
const MAX_TEXT = 600
const MAX_DIFF_STAT_CHARS = 16 * 1024
const DEDUPE_LINE_BUCKET = 5
const SEAT_ROLE = {
  opus: 'Cross-File Seam & Invariant Auditor',
  fable: 'Architecture, Dual-Path & Multi-Stream Omission Auditor',
}

export class WaveReviewUsageError extends Error {}

export const USAGE = `Usage:
  node scripts/wave-post-review.mjs --base <sha> [--head HEAD] [--wave-name <name>] [--queue-file <path>]
      [--out <path>] [--root <dir>] [--dispatch-fix] [--dry-run] [--json]

Tier 2 async post-merge wave audit: 2 read-only seats (opus + fable) via scripts/kovo-dispatch.mjs over
<base>..<head>; deduplicated findings append to --queue-file (default ~/.config/kovo/review-queue.json, last
${MAX_QUEUE_ENTRIES} waves). --dispatch-fix launches one Opus fix stream for open non-kernel P0 findings
(kernel-manifest files are tagged ${NEEDS_R305_LANE}). --dry-run prints the plan and spawns nothing.
KOVO_WAVE_REVIEW_DISPATCH_CMD overrides the dispatcher command (hermetic tests).
Exit: 0 clean/queued/dry-run; 1 invalid args or crash.
`

const clip = (s, n = MAX_TEXT) => {
  const t = String(s ?? '').replace(/\s+/g, ' ').trim()
  return t.length > n ? `${t.slice(0, n - 1)}…` : t
}
export const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^[^a-z0-9]+|-+$/g, '').slice(0, 40) || 'wave'

const VALUE_FLAGS = { '--base': 'base', '--head': 'head', '--wave-name': 'waveName', '--queue-file': 'queueFile', '--out': 'out', '--root': 'root' }
const BOOL_FLAGS = { '--dispatch-fix': 'dispatchFix', '--dry-run': 'dryRun', '--json': 'json', '-h': 'help', '--help': 'help' }

export function parseArgs(argv, env = process.env) {
  const o = { base: null, head: 'HEAD', waveName: null, queueFile: null, out: null, root: null, dispatchFix: false, dryRun: false, json: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (Object.hasOwn(BOOL_FLAGS, a)) o[BOOL_FLAGS[a]] = true
    else if (Object.hasOwn(VALUE_FLAGS, a)) {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) throw new WaveReviewUsageError(`${a} requires a value`)
      o[VALUE_FLAGS[a]] = argv[++i]
    } else throw new WaveReviewUsageError(`unknown argument ${JSON.stringify(a)}`)
  }
  if (o.help) return o
  for (const [k, v] of [['--base', o.base], ['--head', o.head]]) {
    if (!v || !/^[A-Za-z0-9][A-Za-z0-9._/~^@{}-]{0,199}$/.test(v)) throw new WaveReviewUsageError(`${k} must be a git revision (got ${JSON.stringify(v)})`)
  }
  o.queueFile = resolve(o.queueFile ?? join(env.HOME || homedir(), '.config', 'kovo', 'review-queue.json'))
  return o
}

function git(root, args) {
  const r = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

export function loadKernelFiles(root) {
  try {
    const m = JSON.parse(readFileSync(join(root, 'scripts', 'kernel-manifest.json'), 'utf8'))
    return new Set(Array.isArray(m.files) ? m.files : [])
  } catch {
    throw new Error('scripts/kernel-manifest.json unreadable: cannot classify kernel findings (fail closed)')
  }
}

export function buildSeatPrompt({ seat, base, head, waveName, diffStat, changedFiles }) {
  const lens = seat === 'opus'
    ? [`Trace EVERY new export, tool, option, and return field introduced in the range across these UNTOUCHED production entrypoints (and their imports): ${ENTRYPOINTS.join(', ')}.`,
       'Check each against all eight rules below; an edge is a concrete producer -> consumer seam that is missing, dropped, or inconsistent.']
    : ['Independent second-family lens over the FULL wave range: cross-branch omissions (stream A added a producer, stream B changed the consumer, nobody wired both),',
       'dead or legacy dual paths left behind after a stronger primitive landed, check-seam-reachability gaps, and prompt/skill <-> runtime schema drift.']
  return [
    `# Wave post-merge audit (${waveName}) — seat ${seat}: ${SEAT_ROLE[seat]}`,
    '',
    'Defensive QA review of the Kovo scanner codebase. READ-ONLY: do not edit, commit, or run benchmarks/live targets.',
    `Range: \`git diff ${base}..${head}\` (inspect with git show/grep; read payload-heavy files in small slices only).`,
    '',
    ...lens,
    '',
    '## Rules',
    ...Object.entries(RULES).map(([id, d]) => `- ${id} ${d}`),
    '',
    '## Changed files (diff --stat, clipped)',
    '```',
    diffStat.slice(0, MAX_DIFF_STAT_CHARS),
    '```',
    `Changed paths: ${changedFiles.length}.`,
    '',
    '## Output (STRICT)',
    'Reply with ONLY one JSON object, no prose: {"findings":[{"severity":"P0"|"P1","ruleId":"R1".."R8","file":"<repo path>","line":<int>,"edge":"<producer -> consumer seam>","proof":"<file:line evidence, no secrets, no raw probe strings>"}]}.',
    'P0 = a shipped seam is broken / silently dropped in production; P1 = latent debt. Report only evidence-backed findings; `{"findings":[]}` when clean.',
  ].join('\n')
}

/** Extract `{ findings: [...] }` from a seat's final text (raw JSON, fenced block, or embedded object). */
export function parseSeatOutput(text) {
  const s = String(text ?? '').trim()
  if (!s) return null
  const candidates = [s]
  for (const m of s.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)) candidates.unshift(m[1])
  const a = s.indexOf('{')
  const b = s.lastIndexOf('}')
  if (a >= 0 && b > a) candidates.push(s.slice(a, b + 1))
  for (const c of candidates) {
    try {
      const v = JSON.parse(c)
      if (v && Array.isArray(v.findings)) return v
    } catch {
      // try next candidate
    }
  }
  return null
}

/** Validate one seat's findings; invalid rows are counted (never silently kept). */
export function normalizeFindings(raw, seat) {
  const findings = []
  let dropped = 0
  for (const f of Array.isArray(raw) ? raw : []) {
    const line = Number(f?.line ?? 0)
    if (!f || !SEVERITIES.includes(f.severity) || !Object.hasOwn(RULES, f.ruleId) || typeof f.file !== 'string' || !f.file.trim() || !Number.isInteger(line) || line < 0) {
      dropped++
      continue
    }
    findings.push({ severity: f.severity, ruleId: f.ruleId, file: f.file.trim().replace(/^\.\//, ''), line, edge: clip(f.edge), proof: clip(f.proof), seat })
  }
  return { findings, dropped }
}

export const findingKey = (f) => `${f.ruleId}|${f.file}|${Math.floor(f.line / DEDUPE_LINE_BUCKET)}`

/** Merge per-seat findings; same `(ruleId, file, line bucket)` collapses and records every corroborating seat. */
export function mergeSeatFindings(perSeat, kernelFiles = new Set()) {
  const byKey = new Map()
  for (const [seat, list] of Object.entries(perSeat)) {
    for (const f of list) {
      const key = findingKey(f)
      const cur = byKey.get(key)
      if (!cur) {
        byKey.set(key, { key, severity: f.severity, ruleId: f.ruleId, file: f.file, line: f.line, edge: f.edge, proof: f.proof, seats: [seat] })
        continue
      }
      if (!cur.seats.includes(seat)) cur.seats.push(seat)
      if (f.severity === 'P0' && cur.severity !== 'P0') Object.assign(cur, { severity: 'P0', line: f.line, edge: f.edge, proof: f.proof })
    }
  }
  return [...byKey.values()]
    .map(({ seats, ...f }) => ({
      ...f,
      seats,
      ...(seats.length > 1 ? { corroboratedBy: [...seats].sort((x, y) => SEATS.indexOf(x) - SEATS.indexOf(y)) } : {}),
      status: kernelFiles.has(f.file) ? NEEDS_R305_LANE : 'open',
    }))
    .sort((x, y) => (x.severity === y.severity ? (y.seats.length - x.seats.length) || x.file.localeCompare(y.file) || x.line - y.line : x.severity === 'P0' ? -1 : 1))
}

export function buildFixPrompt({ waveName, base, head, findings }) {
  return [
    `# Wave fix stream (${waveName}): close P0 cross-file seam findings from the post-merge audit of ${base}..${head}`,
    '',
    'Each item below was flagged by the Tier 2 wave audit (seats in brackets; corroborated items are highest confidence).',
    'First re-verify each finding against HEAD; drop any that no longer reproduce and say so in your final message.',
    'Fix the MECHANISM (AGENTS.md "Systemic fixes over point patches"): wire the seam through the one authoritative path,',
    'add a fast class-level contract test per fixed edge, and keep every confirmation-kernel file untouched.',
    '',
    ...findings.map((f) => `- ${f.file}:${f.line} ${f.ruleId} [${f.seats.join('+')}] edge: ${f.edge} — proof: ${f.proof}`),
    '',
    'Exclusive file lease: the files listed above plus new tests under tests/. Validate with targeted `node --test`,',
    '`npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`, `bash scripts/worker-gate.sh --preflight`, `bash scripts/sim-gate.sh`.',
    'Commit on your agents/<stream> branch; do not push or touch main.',
  ].join('\n')
}

/** Atomic append (tmp + rename) of one wave entry; history keeps the newest MAX_QUEUE_ENTRIES waves. */
export function appendToQueue(queueFile, entry, maxEntries = MAX_QUEUE_ENTRIES) {
  let queue = { version: 1, waves: [] }
  if (existsSync(queueFile)) {
    try {
      const prev = JSON.parse(readFileSync(queueFile, 'utf8'))
      if (prev && Array.isArray(prev.waves)) queue = { version: 1, waves: prev.waves }
      else throw new Error('missing waves[]')
    } catch (err) {
      throw new Error(`review queue ${queueFile} is not a valid queue file (${err.message}); refusing to overwrite`)
    }
  }
  queue.waves.push(entry)
  if (queue.waves.length > maxEntries) queue.waves = queue.waves.slice(-maxEntries)
  mkdirSync(dirname(queueFile), { recursive: true })
  const tmp = `${queueFile}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify(queue, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, queueFile)
  return queue
}

/** Run the dispatcher (or the hermetic stub) with argv; stdout captured, stderr passed through. */
function runDispatcher(root, args, env) {
  const stub = env.KOVO_WAVE_REVIEW_DISPATCH_CMD
  const [cmd, lead] = stub ? ['sh', ['-c', `${stub} "$@"`, 'wave-post-review']] : [process.execPath, [join(SCRIPT_DIR, 'kovo-dispatch.mjs')]]
  const r = spawnSync(cmd, [...lead, ...args], { cwd: root, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 64 * 1024 * 1024 })
  return { code: r.status ?? 1, stdout: r.stdout ?? '', error: r.error?.message ?? null }
}

/** Seat output: its --out file, else the worker log named in the dispatch summary, else a `{"seat",...}` stdout line. */
export function collectSeatText({ seat, stream, outFile, dispatchStdout }) {
  if (existsSync(outFile)) return { text: readFileSync(outFile, 'utf8'), source: 'out' }
  for (const line of dispatchStdout.split('\n')) {
    const cols = line.split(' | ')
    if (cols.length >= 7 && cols[0].trim() === stream) {
      const log = cols[cols.length - 1].trim()
      if (log && log !== '-' && existsSync(log)) {
        const body = readFileSync(log, 'utf8')
        const text = parseJobLog(body).resultText ?? extractFinalResult(body)
        if (text) return { text, source: 'log' }
      }
    }
    const t = line.trim()
    if (t.startsWith('{') && t.includes('"seat"')) {
      try {
        const v = JSON.parse(t)
        if (v.seat === seat && Array.isArray(v.findings)) return { text: t, source: 'stdout' }
      } catch {
        // not a seat line
      }
    }
  }
  return { text: null, source: null }
}

export function runWaveReview(o, env = process.env) {
  const root = resolve(o.root ?? (git(process.cwd(), ['rev-parse', '--show-toplevel']).stdout || process.cwd()))
  const baseSha = git(root, ['rev-parse', '--verify', `${o.base}^{commit}`]).stdout
  const headSha = git(root, ['rev-parse', '--verify', `${o.head}^{commit}`]).stdout
  if (!baseSha || !headSha) throw new WaveReviewUsageError(`cannot resolve --base ${o.base} / --head ${o.head} in ${root}`)
  const waveName = o.waveName ?? `wave-${baseSha.slice(0, 8)}-${headSha.slice(0, 8)}`
  const waveSlug = slug(waveName)
  const kernelFiles = loadKernelFiles(root)
  const diffStat = git(root, ['diff', '--stat=200', `${baseSha}..${headSha}`]).stdout
  const changedFiles = git(root, ['diff', '--name-only', `${baseSha}..${headSha}`]).stdout.split('\n').filter(Boolean)

  const work = mkdtempSync(join(env.KOVO_WAVE_REVIEW_WORK_DIR || tmpdir(), `wave-review-${waveSlug}-`))
  const jobs = SEATS.map((seat) => {
    const stream = `wr-${waveSlug}-${seat}`
    const promptFile = join(work, `${seat}.prompt.md`)
    writeFileSync(promptFile, buildSeatPrompt({ seat, base: baseSha, head: headSha, waveName, diffStat, changedFiles }))
    return { stream, promptFile, model: seat, mode: 'research', out: join(work, `${seat}.result.txt`) }
  })
  const batchFile = join(work, 'batch.json')
  writeFileSync(batchFile, `${JSON.stringify(jobs, null, 2)}\n`)
  const seatArgs = ['--batch', batchFile, '--pool', 'auto']
  const base = { wave: waveName, base: baseSha, head: headSha, changedFiles: changedFiles.length, workDir: work }
  if (o.dryRun) return { status: 'DRY_RUN', ...base, plan: { seats: jobs, dispatch: seatArgs, queueFile: o.queueFile, dispatchFix: o.dispatchFix } }

  const d = runDispatcher(root, seatArgs, env)
  const perSeat = {}
  const seatReports = {}
  for (const job of jobs) {
    const seat = job.model
    const { text, source } = collectSeatText({ seat, stream: job.stream, outFile: job.out, dispatchStdout: d.stdout })
    const parsed = parseSeatOutput(text)
    const { findings, dropped } = normalizeFindings(parsed?.findings, seat)
    perSeat[seat] = findings
    seatReports[seat] = { ok: Boolean(parsed), source, findings: findings.length, droppedInvalid: dropped, ...(parsed ? {} : { error: text ? 'unparseable_output' : 'no_output' }) }
  }
  let findings = mergeSeatFindings(perSeat, kernelFiles)
  const truncated = Math.max(0, findings.length - MAX_FINDINGS_PER_WAVE)
  findings = findings.slice(0, MAX_FINDINGS_PER_WAVE)
  const incomplete = SEATS.filter((s) => !seatReports[s].ok)

  let fix = null
  const p0 = findings.filter((f) => f.severity === 'P0' && f.status === 'open')
  if (o.dispatchFix && p0.length > 0) {
    const stream = `wave-fix-${waveSlug}`.slice(0, 64)
    const promptFile = join(work, 'fix.prompt.md')
    writeFileSync(promptFile, buildFixPrompt({ waveName, base: baseSha, head: headSha, findings: p0 }))
    const r = runDispatcher(root, ['--stream', stream, '--prompt-file', promptFile, '--model', 'opus', '--mode', 'implement', '--pool', 'auto', '--auto-merge'], env)
    fix = { stream, promptFile, exit: r.code, findings: p0.length }
    if (r.code === 0) for (const f of p0) f.status = 'fix_dispatched'
  }
  const kernelHeld = findings.filter((f) => f.status === NEEDS_R305_LANE).length
  const status = incomplete.length === SEATS.length ? 'INCOMPLETE' : findings.length === 0 ? (incomplete.length ? 'INCOMPLETE' : 'CLEAN') : 'QUEUED'
  const entry = {
    at: new Date().toISOString(),
    status,
    ...base,
    dispatchExit: d.code,
    seats: seatReports,
    counts: { total: findings.length, p0: findings.filter((f) => f.severity === 'P0').length, corroborated: findings.filter((f) => f.corroboratedBy).length, kernelHeld, truncated },
    ...(fix ? { fix } : {}),
    findings,
  }
  appendToQueue(o.queueFile, entry)
  if (o.out) {
    mkdirSync(dirname(resolve(o.out)), { recursive: true })
    writeFileSync(resolve(o.out), `${JSON.stringify(entry, null, 2)}\n`)
  }
  return { ...entry, queueFile: o.queueFile }
}

export function formatTable(r) {
  if (r.status === 'DRY_RUN') return `[wave-post-review] DRY_RUN ${r.wave} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)} seats=${r.plan.seats.map((s) => s.stream).join(',')}\n`
  const seats = SEATS.map((s) => `${s}=${r.seats[s].ok ? r.seats[s].findings : r.seats[s].error}`).join(' ')
  const lines = [`[wave-post-review] ${r.status} ${r.wave} ${r.base.slice(0, 8)}..${r.head.slice(0, 8)} findings=${r.counts.total} p0=${r.counts.p0} corroborated=${r.counts.corroborated} kernelHeld=${r.counts.kernelHeld} ${seats}`]
  if (r.findings.length) lines.push('SEV | RULE | FILE:LINE | SEATS | STATUS | EDGE')
  for (const f of r.findings) lines.push(`${f.severity} | ${f.ruleId} | ${f.file}:${f.line} | ${f.seats.join('+')} | ${f.status} | ${clip(f.edge, 120)}`)
  if (r.fix) lines.push(`fix stream ${r.fix.stream} exit=${r.fix.exit} (${r.fix.findings} P0)`)
  lines.push(`queue: ${r.queueFile}`)
  return `${lines.join('\n')}\n`
}

export function main(argv = process.argv.slice(2), env = process.env) {
  let o
  try {
    o = parseArgs(argv, env)
  } catch (err) {
    process.stderr.write(`wave-post-review: ${err.message}\n${USAGE}`)
    return 1
  }
  if (o.help) {
    process.stdout.write(USAGE)
    return 0
  }
  try {
    const r = runWaveReview(o, env)
    process.stdout.write(o.json ? `${JSON.stringify(r)}\n` : formatTable(r))
    return 0
  } catch (err) {
    process.stderr.write(`wave-post-review: ${err?.message ?? err}\n`)
    return 1
  }
}

const invoked = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : ''
if (invoked === import.meta.url) process.exitCode = main()
