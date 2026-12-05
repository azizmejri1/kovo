#!/usr/bin/env node
/**
 * Bug-hunt factory `$0` diff-gate (`.agents/skills/bug-hunt-factory/SKILL.md` Step 1). Decides,
 * with zero LLM calls, whether the recurring defensive QA audit runs the full multi-lens sweep
 * (`RUN_FULL`), only the `$0` soak (`SOAK_ONLY`), or yields to a red main (`YIELD_RED_MAIN`).
 * State: atomic JSON ledger `~/.config/kovo/bug-hunt-ledger.json` (`--ledger` override).
 * Usage: [--json] [--ledger p] [--repo p] [--min-commits 3] [--min-loc 250] [--red-lock p]
 *   | --mark-audited <sha> [--advance-rotation 2] [--summary <json>] | --record-finding <json>
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / git failure.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

export const LENSES = Object.freeze([
  ...['storage-ui-mcp', 'kernel-replay-narrative', 'c16-protocol-floor'],
  ...['real-cve-circularity', 'lifecycle-concurrency', 'accel-vel-infra'],
])
export const LENS_MODELS = Object.freeze(['opus', 'fable'])
/** Production paths only: test dirs and `*.test.*` files never count toward the diff gate. */
export const PRODUCTION_PATHSPEC = Object.freeze([
  ...['src', 'scripts', 'packages', 'worker', ':(exclude)tests'],
  ...[':(exclude,glob)**/tests/**', ':(exclude,glob)**/*.test.*'],
])
export const OPEN_STATUSES = Object.freeze(['open', 'in_flight'])
export const CLOSED_STATUSES = Object.freeze(['fixed', 'wont_fix'])
const MAX_RUNS = 50
const MAX_LEASE_FILES = 400
const MAX_FINGERPRINTS = 500
const CONFIG_DIR = join(homedir(), '.config', 'kovo')
// Same state dirs as merge-stream.sh / sync-priorities.mjs, so the gate sees the real red lock.
const STATE_DIR = process.env.KOVO_STATE_DIR || CONFIG_DIR
const GATE_DIR = process.env.KOVO_GATE_STATE_DIR || CONFIG_DIR

/** Expected failures carry an exit code (1 bad input, 2 corrupt state / git failure). */
const fail = (message, exitCode = 1) => Object.assign(new Error(message), { exitCode })

/** Runs git; returns stdout, or `null` on failure when `soft` (else throws exit-2 error). */
function git(repo, args, soft = false) {
  try {
    const opts = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 << 20 }
    return execFileSync('git', ['-C', repo, ...args], opts)
  } catch (err) {
    if (soft) return null
    const why = String(err.stderr || err.message)
      .split('\n')
      .find(Boolean)
    throw fail(`git ${args[0]} failed in ${repo}: ${why}`, 2)
  }
}

const EMPTY_LEDGER = '{"lastAuditedSha":null,"rotationCursor":0,"runs":[],"findings":{}}'
export const emptyLedger = () => JSON.parse(EMPTY_LEDGER)
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v)

/** Missing ledger -> empty; unparseable ledger fails fast (never silently overwritten). */
export function loadLedger(path) {
  if (!existsSync(path)) return emptyLedger()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw)) throw fail(`corrupt ledger ${path}: top level must be an object`, 2)
  const cursor = raw.rotationCursor
  return {
    lastAuditedSha: typeof raw.lastAuditedSha === 'string' ? raw.lastAuditedSha : null,
    rotationCursor: Number.isInteger(cursor) && cursor >= 0 ? cursor % LENSES.length : 0,
    runs: Array.isArray(raw.runs) ? raw.runs : [],
    findings: isObj(raw.findings) ? raw.findings : {},
  }
}

/** Atomic write: temp file in the same dir + `renameSync`. */
export function saveLedger(path, ledger) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`
  try {
    writeFileSync(tmp, `${JSON.stringify(ledger, null, 2)}\n`, { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

export function selectLenses(cursor) {
  return LENS_MODELS.map((model, i) => ({ lens: LENSES[(cursor + i) % LENSES.length], model }))
}

function isReachable(repo, sha) {
  if (!sha || !/^[0-9a-f]{4,64}$/i.test(sha)) return false
  if (git(repo, ['cat-file', '-e', `${sha}^{commit}`], true) === null) return false
  return git(repo, ['merge-base', '--is-ancestor', sha, 'HEAD'], true) !== null
}

export function computeDelta(repo, baseSha) {
  const range = `${baseSha}..HEAD`
  const revs = git(repo, ['rev-list', '--no-merges', range, '--', ...PRODUCTION_PATHSPEC])
  const numstat = git(repo, ['diff', '--numstat', range, '--', ...PRODUCTION_PATHSPEC])
  let loc = 0
  for (const line of numstat.split('\n')) {
    for (const n of line.split('\t').slice(0, 2)) if (/^\d+$/.test(n)) loc += Number(n)
  }
  return { range, nonTestCommits: revs.split('\n').filter(Boolean).length, nonTestChangedLoc: loc }
}

const unquote = p => p.replace(/^.* -> /, '').replace(/^"|"$/g, '')
const porcelainPaths = out =>
  out.split('\n').flatMap(l => (l.length > 3 ? [unquote(l.slice(3))] : []))

/** Dirty files across every non-main worktree, so auto-fix dispatch never collides with a lease. */
export function activeLeases(repo) {
  const blocks = (git(repo, ['worktree', 'list', '--porcelain'], true) ?? '').split('\n\n')
  const files = new Set()
  const worktrees = []
  blocks.forEach((block, idx) => {
    const lines = block.split('\n')
    const path = lines.find(l => l.startsWith('worktree '))?.slice(9)
    const branch = lines.find(l => l.startsWith('branch '))?.slice(18) ?? null
    const skip = lines.includes('bare') || lines.some(l => l.startsWith('prunable'))
    if (idx === 0 || !path || skip || branch === 'main' || !existsSync(path)) return
    const status = git(path, ['status', '--porcelain', '--untracked-files=all'], true)
    const dirty = status === null ? [] : porcelainPaths(status)
    if (dirty.length) worktrees.push({ path, branch, dirty: dirty.length })
    for (const f of dirty) files.add(f)
  })
  const sorted = [...files].sort()
  return {
    activeLeaseFiles: sorted.slice(0, MAX_LEASE_FILES),
    activeLeaseFilesTruncated: sorted.length > MAX_LEASE_FILES,
    worktrees,
  }
}

export function fingerprintsByStatus(ledger) {
  const entries = Object.entries(ledger.findings)
  const pick = st => entries.filter(([, f]) => st.includes(f?.status)).map(([fp]) => fp)
  const cap = fps => fps.sort().slice(0, MAX_FINGERPRINTS)
  return {
    knownOpenFingerprints: cap(pick(OPEN_STATUSES)),
    knownFixedFingerprints: cap(pick(CLOSED_STATUSES)),
  }
}

export function evaluateGate({ repo, ledgerPath, redLockPath, minCommits, minLoc }) {
  if (existsSync(redLockPath)) {
    const reason = readFileSync(redLockPath, 'utf8').split('\n')[0].trim().slice(0, 200) || null
    return { action: 'YIELD_RED_MAIN', redLock: redLockPath, reason }
  }
  const ledger = loadLedger(ledgerPath)
  const headSha = git(repo, ['rev-parse', 'HEAD']).trim()
  const initialRun = !isReachable(repo, ledger.lastAuditedSha)
  const delta = initialRun
    ? { range: null, nonTestCommits: null, nonTestChangedLoc: null }
    : computeDelta(repo, ledger.lastAuditedSha)
  const full = initialRun || delta.nonTestCommits >= minCommits || delta.nonTestChangedLoc >= minLoc
  return {
    action: full ? 'RUN_FULL' : 'SOAK_ONLY',
    headSha,
    lastAuditedSha: ledger.lastAuditedSha,
    initialRun,
    ...delta,
    thresholds: { minCommits, minLoc },
    rotationCursor: ledger.rotationCursor,
    lenses: selectLenses(ledger.rotationCursor),
    ...activeLeases(repo),
    ...fingerprintsByStatus(ledger),
    ledger: ledgerPath,
  }
}

export function markAudited({ repo, ledgerPath, sha, advance = 2, summary = null }) {
  const resolved = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], true)?.trim()
  if (!resolved) throw fail(`--mark-audited: cannot resolve commit ${sha}`)
  const ledger = loadLedger(ledgerPath)
  const run = { sha: resolved, previousSha: ledger.lastAuditedSha, at: new Date().toISOString() }
  run.lenses = selectLenses(ledger.rotationCursor).map(l => l.lens)
  if (summary) run.summary = summary
  ledger.runs = [...ledger.runs, run].slice(-MAX_RUNS)
  ledger.lastAuditedSha = resolved
  const rotationCursor = (ledger.rotationCursor = (ledger.rotationCursor + advance) % LENSES.length)
  saveLedger(ledgerPath, ledger)
  const nextLenses = selectLenses(rotationCursor)
  return { action: 'MARKED_AUDITED', lastAuditedSha: resolved, rotationCursor, nextLenses }
}

/** Deterministic key: explicit `id`, else `file:symbol:class`. */
export function fingerprintOf(f) {
  if (typeof f.id === 'string' && f.id.trim()) return f.id.trim()
  const parts = [f.file, f.symbol, f.class]
  if (parts.every(v => typeof v === 'string' && v.trim())) return parts.join(':')
  throw fail('--record-finding: needs a non-empty `id` or `file` + `symbol` + `class`')
}

export function recordFinding({ ledgerPath, finding }) {
  const id = fingerprintOf(finding)
  const status = finding.status ?? 'open'
  const statuses = [...OPEN_STATUSES, ...CLOSED_STATUSES]
  if (!statuses.includes(status)) throw fail(`status must be ${statuses.join('|')}`)
  const ledger = loadLedger(ledgerPath)
  const prev = ledger.findings[id] ?? {}
  const pick = k => finding[k] ?? prev[k] ?? null
  const entry = { id, severity: pick('severity'), status, file: pick('file'), line: pick('line') }
  entry.summary = pick('summary')
  if (pick('fixBranch')) entry.fixBranch = pick('fixBranch')
  entry.updatedAt = new Date().toISOString()
  ledger.findings[id] = entry
  saveLedger(ledgerPath, ledger)
  return { action: 'RECORDED_FINDING', fingerprint: id, created: !prev.id, finding: entry }
}

function jsonObject(raw, flag) {
  let v
  try {
    v = JSON.parse(raw)
  } catch (err) {
    throw fail(`${flag}: invalid JSON (${err.message})`)
  }
  if (!isObj(v)) throw fail(`${flag}: expected a JSON object`)
  return v
}

function intFlag(raw, flag, min) {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min) throw fail(`${flag} must be an integer >= ${min}`)
  return n
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  ledger: { type: 'string', default: join(STATE_DIR, 'bug-hunt-ledger.json') },
  repo: { type: 'string', default: '.' },
  'min-commits': { type: 'string', default: '3' },
  'min-loc': { type: 'string', default: '250' },
  'red-lock': { type: 'string', default: join(GATE_DIR, 'main-red.lock') },
  'mark-audited': { type: 'string' },
  'advance-rotation': { type: 'string', default: '2' },
  summary: { type: 'string' },
  'record-finding': { type: 'string' },
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const repo = resolve(values.repo)
    const ledgerPath = resolve(values.ledger)
    const mark = values['mark-audited']
    const finding = values['record-finding']
    let result
    if (mark !== undefined && finding !== undefined) {
      throw fail('--mark-audited and --record-finding are mutually exclusive')
    } else if (mark !== undefined) {
      const summary = values.summary === undefined ? null : jsonObject(values.summary, '--summary')
      const advance = intFlag(values['advance-rotation'], '--advance-rotation', 0)
      result = markAudited({ repo, ledgerPath, sha: mark, advance, summary })
    } else if (finding !== undefined) {
      result = recordFinding({ ledgerPath, finding: jsonObject(finding, '--record-finding') })
    } else {
      const minCommits = intFlag(values['min-commits'], '--min-commits', 1)
      const minLoc = intFlag(values['min-loc'], '--min-loc', 1)
      const redLockPath = resolve(values['red-lock'])
      result = evaluateGate({ repo, ledgerPath, redLockPath, minCommits, minLoc })
    }
    out(`${JSON.stringify(result, null, values.json ? 0 : 2)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`bug-hunt-gate: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
