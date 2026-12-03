#!/usr/bin/env node
/**
 * Deterministic auto-sync for the live status block of `~/.config/kovo/priorities.md`.
 *
 * Rewrites ONLY the fenced `<!-- AUTO:LIVE-START --> ... <!-- AUTO:LIVE-END -->` block from
 * ground truth (git `main` + recent merges + merge-gate note, `agents/*` worktrees, the
 * `worker-registry.json` written by `scripts/dispatch-worker.mjs`, `tests/QUARANTINE.json`,
 * and `main-red.lock`). Everything outside the markers (curated strategy) is preserved
 * verbatim. Writes are atomic (`<file>.tmp.<pid>` + chmod 0600 + rename). $0 LLM, zero deps.
 * Triggered by `merge-stream.sh` (after a PASS fast-forward) and `dispatch-worker.mjs`
 * (worker start/exit). Never fails its caller: errors go to stderr and the CLI exits 0.
 * Usage: node scripts/sync-priorities.mjs [--out <path>] [--repo <path>] [--registry <path>] [--quiet]
 * Env: KOVO_STATE_DIR (default ~/.config/kovo; holds priorities.md + worker-registry.json),
 *      KOVO_GATE_STATE_DIR (main-red.lock dir), KOVO_PRIORITIES_SYNC=0 (kill switch).
 */
import { execFile } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const LIVE_START = '<!-- AUTO:LIVE-START -->'
export const LIVE_END = '<!-- AUTO:LIVE-END -->'
/** Quarantine entries expiring before this date are the kernel-verdict burn-down set. */
export const KERNEL_EXPIRY_CUTOFF = '2026-12-20'
/** A `running` entry whose PID is dead is shown as stale, then pruned after 15 minutes. */
export const STALE_PRUNE_MS = 15 * 60 * 1000
/** Finished (`done`/`handoff`/`failed`) entries are pruned after 2 hours. */
export const FINISHED_PRUNE_MS = 2 * 60 * 60 * 1000
export const RECENT_MERGES = 8
const DEFAULT_REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export function kovoStateDir(env = process.env) {
  return env.KOVO_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
}
export function defaultPaths(env = process.env) {
  const state = kovoStateDir(env)
  const gate = env.KOVO_GATE_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
  return { out: join(state, 'priorities.md'), registry: join(state, 'worker-registry.json'), redLock: join(gate, 'main-red.lock') }
}

export function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

/** Atomic write: `<file>.tmp.<pid>` (mode 0600) then rename, so readers never see a partial file. */
export function writeFileAtomic(path, text) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.tmp.${process.pid}`
  try {
    writeFileSync(tmp, text, { mode: 0o600 })
    chmodSync(tmp, 0o600)
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

export function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

/**
 * Normalize a registry object: dead `running` PIDs become `exited (stale pid)` (pruned after
 * STALE_PRUNE_MS); finished entries are pruned after FINISHED_PRUNE_MS. Pure given `isAlive`.
 */
export function reconcileRegistry(raw, { now = Date.now(), isAlive = pidAlive } = {}) {
  const src = raw && typeof raw === 'object' && raw.workers && typeof raw.workers === 'object' ? raw.workers : {}
  const workers = {}
  for (const [key, entry] of Object.entries(src)) {
    if (!entry || typeof entry !== 'object') continue
    const e = { ...entry }
    const touched = Date.parse(e.finishedAt ?? e.updatedAt ?? e.startedAt ?? '') || 0
    if (e.status === 'running' && !e.finishedAt && !isAlive(e.pid)) {
      if (now - touched > STALE_PRUNE_MS) continue
      e.status = 'exited (stale pid)'
    } else if (e.status !== 'running' && e.status !== 'exited (stale pid)' && now - touched > FINISHED_PRUNE_MS) {
      continue
    }
    workers[key] = e
  }
  return { version: 1, workers }
}

/** Extract the canonical KERNEL_TEST_RE from scripts/test-tiers.ts (single source of truth). */
export function loadKernelTestRe(repo) {
  try {
    const m = /KERNEL_TEST_RE\s*=\s*\/(.+)\/([a-z]*)\s*$/m.exec(readFileSync(join(repo, 'scripts', 'test-tiers.ts'), 'utf8'))
    return m ? new RegExp(m[1], m[2]) : null
  } catch {
    return null
  }
}

export function summarizeQuarantine(q, { kernelRe = null, cutoff = KERNEL_EXPIRY_CUTOFF } = {}) {
  const entries = Array.isArray(q?.entries) ? q.entries : []
  let kernel = 0
  let earliest = null
  let earliestCount = 0
  for (const e of entries) {
    const exp = typeof e?.expires === 'string' ? e.expires : null
    if (e?.isKernel === true || (kernelRe && kernelRe.test(String(e?.file ?? ''))) || (exp && exp < cutoff)) kernel++
    if (!exp) continue
    if (!earliest || exp < earliest) [earliest, earliestCount] = [exp, 1]
    else if (exp === earliest) earliestCount++
  }
  return { total: entries.length, kernel, earliest, earliestCount, maxTotal: q?.maxQuarantinedCases ?? null, maxKernel: q?.maxKernelVerdictQuarantinedCases ?? null }
}

/** Replace only the fenced block; prepend it when the file is empty or lacks markers. */
export function replaceLiveBlock(existing, body) {
  const block = `${LIVE_START}\n${body.trim()}\n${LIVE_END}`
  const text = existing ?? ''
  const s = text.indexOf(LIVE_START)
  const e = s >= 0 ? text.indexOf(LIVE_END, s + LIVE_START.length) : -1
  if (s >= 0 && e >= 0) return text.slice(0, s) + block + text.slice(e + LIVE_END.length)
  return text.trim() ? `${block}\n\n${text}` : `${block}\n`
}

function git(repo, args) {
  return new Promise((done) => {
    execFile('git', ['-C', repo, ...args], { encoding: 'utf8', timeout: 5000, maxBuffer: 4 << 20 }, (err, stdout) =>
      done(err ? null : stdout.trimEnd()),
    )
  })
}

export function parseWorktrees(porcelain) {
  const out = []
  for (const chunk of String(porcelain ?? '').split(/\n\n+/)) {
    const path = /^worktree (.+)$/m.exec(chunk)?.[1]
    const ref = /^branch refs\/heads\/(.+)$/m.exec(chunk)?.[1]
    if (!path || !ref || !ref.startsWith('agents/') || /^prunable/m.test(chunk) || path.includes('/merge-slots/')) continue
    out.push({ path, branch: ref, stream: ref.slice('agents/'.length) })
  }
  return out
}

/** Gather ground truth. All git calls run concurrently (two waves) to stay well under 150ms. */
export async function collect({ repo = DEFAULT_REPO, registry, redLock, now = Date.now(), isAlive = pidAlive } = {}) {
  const paths = defaultPaths()
  const [mainSha, originSha, ahead, log, note, wtRaw, refsRaw] = await Promise.all([
    git(repo, ['rev-parse', '--short', 'main']),
    git(repo, ['rev-parse', '--verify', '-q', '--short', 'origin/main']),
    git(repo, ['rev-list', '--count', 'origin/main..main']),
    git(repo, ['log', '--first-parent', '-n', String(RECENT_MERGES), '--format=%h%x1f%ct%x1f%P%x1f%s', 'main']),
    git(repo, ['notes', '--ref=refs/notes/merge-gate', 'show', 'main']),
    git(repo, ['worktree', 'list', '--porcelain']),
    git(repo, ['for-each-ref', 'refs/heads/agents', '--format=%(refname:short)%09%(committerdate:unix)%09%(ahead-behind:main)']),
  ])
  const commits = (log ? log.split('\n') : []).map((line) => {
    const [sha, ct, parents, subject] = line.split('\x1f')
    return { sha, ct: Number(ct), mergedParent: parents?.split(' ')[1] ?? null, subject: subject ?? '' }
  })
  const refs = new Map()
  for (const line of (refsRaw ?? '').split('\n').filter(Boolean)) {
    const [name, ct, aheadBehind] = line.split('\t')
    refs.set(name, { ct: Number(ct), ahead: Number(aheadBehind?.split(' ')[0]) })
  }
  const worktrees = parseWorktrees(wtRaw).filter((w) => existsSync(w.path))
  const mergedParents = commits.map((c) => c.mergedParent).filter(Boolean)
  const [parentLog, ...dirty] = await Promise.all([
    mergedParents.length ? git(repo, ['log', '--no-walk=unsorted', '--format=%H%x1f%s', ...mergedParents]) : '',
    ...worktrees.map((w) => git(w.path, ['status', '--porcelain'])),
  ])
  const parentSubject = new Map((parentLog ?? '').split('\n').filter(Boolean).map((l) => l.split('\x1f')))
  for (const c of commits) c.mergedSubject = c.mergedParent ? parentSubject.get(c.mergedParent) ?? null : null
  worktrees.forEach((w, i) => Object.assign(w, refs.get(w.branch) ?? {}, { dirty: dirty[i] == null ? null : dirty[i].length > 0 }))
  return {
    now,
    main: { sha: mainSha, originSha, ahead: originSha && ahead != null ? Number(ahead) : null, gatePass: note ? /merge-gate: PASS/.test(note) : null },
    commits,
    worktrees,
    registry: reconcileRegistry(readJson(registry ?? paths.registry), { now, isAlive }),
    quarantine: summarizeQuarantine(readJson(join(repo, 'tests', 'QUARANTINE.json')), { kernelRe: loadKernelTestRe(repo) }),
    redLocked: existsSync(redLock ?? paths.redLock),
  }
}

const cell = (s, max = 110) => {
  const t = String(s ?? '').replace(/\s+/g, ' ').replace(/\|/g, '\\|')
  return t.length > max ? `${t.slice(0, max - 1)}…` : t
}
export function fmtAge(unixSec, now) {
  if (!Number.isFinite(unixSec) || unixSec <= 0) return '—'
  const s = Math.max(0, Math.round(now / 1000 - unixSec))
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}
export function fmtStamp(now) {
  const d = new Date(now)
  const p = (n) => String(n).padStart(2, '0')
  const tz = d.toLocaleTimeString('en-US', { timeZoneName: 'short' }).split(' ').pop()
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())} ${tz}`
}
const STATUS_RANK = { running: 0, 'exited (stale pid)': 1, handoff: 2, failed: 3, done: 4 }

export function renderLiveBlock(data) {
  const { now, main, commits, worktrees, registry, quarantine: q, redLocked } = data
  const origin = main.originSha ? `${main.ahead ?? '?'} commits ahead of \`origin/main\` \`${main.originSha}\`` : 'no `origin/main`'
  const gate = main.gatePass === true ? 'merge-gate PASS' : main.gatePass === false ? 'merge-gate note (not PASS)' : 'no merge-gate note'
  const cliff = q.earliest ? `, next expiry \`${q.earliest}\` ×${q.earliestCount}` : ''
  const lines = [
    `*Auto-synced ${fmtStamp(now)} by \`scripts/sync-priorities.mjs\` — do not hand-edit inside AUTO:LIVE markers · \`main\` = \`${main.sha ?? '?'}\` (${origin}, ${gate}) · \`main-red.lock\`: **${redLocked ? 'LOCKED' : 'CLEAR'}** · Quarantines: \`${q.total}\` total (\`${q.kernel}\` kernel${cliff})*`,
    '',
    `### Recent \`main\` History (last ${commits.length}, first-parent)`,
    '| SHA | When | Stream | Summary |',
    '| :--- | :--- | :--- | :--- |',
  ]
  for (const c of commits) {
    const m = /^Merge branch '([^']+)'/.exec(c.subject)
    const stream = m ? `**\`${cell(m[1].replace(/^agents\//, ''), 60)}\`**` : '—'
    lines.push(`| \`${c.sha}\` | ${fmtAge(c.ct, now)} | ${stream} | ${cell(m ? c.mergedSubject ?? c.subject : c.subject)} |`)
  }
  const regEntries = Object.entries(registry.workers)
  const used = new Set()
  const rows = worktrees.map((w) => {
    const hit = regEntries.find(([key, e]) => e.branch === w.branch || key === w.stream)
    if (hit) used.add(hit[0])
    return { stream: w.stream, reg: hit?.[1], ahead: w.ahead, dirty: w.dirty, ct: w.ct }
  })
  for (const [key, e] of regEntries) if (!used.has(key)) rows.push({ stream: e.stream ?? key, reg: e, ahead: null, dirty: null, ct: null })
  const rank = (r) => (r.reg ? STATUS_RANK[r.reg.status] ?? 5 : 6)
  rows.sort((a, b) => rank(a) - rank(b) || a.stream.localeCompare(b.stream))
  const running = rows.filter((r) => r.reg?.status === 'running').length
  const mergeable = rows.filter((r) => r.dirty === false && r.ahead > 0).length
  lines.push('', `### Active Streams (${worktrees.length} \`agents/*\` worktrees · ${running} running · ${mergeable} clean + ahead)`)
  lines.push('| Stream | Worker | Status | Ahead | Tree | Last commit |', '| :--- | :--- | :--- | :--- | :--- | :--- |')
  for (const r of rows) {
    const e = r.reg
    const worker = e ? cell([e.model, [e.tier, e.mode].filter(Boolean).join('/')].filter(Boolean).join(' · '), 60) : '— (unregistered)'
    const status = e ? `**${cell(e.status, 30)}**${e.exitCode != null ? ` (exit ${e.exitCode}${e.headSha ? ` @ \`${e.headSha}\`` : ''})` : ''}` : '—'
    const tree = r.dirty == null ? '—' : r.dirty ? 'dirty' : 'clean'
    lines.push(`| **\`${cell(r.stream, 60)}\`** | ${worker} | ${status} | ${r.ahead == null || Number.isNaN(r.ahead) ? '—' : `+${r.ahead}`} | ${tree} | ${fmtAge(r.ct, now)} |`)
  }
  if (rows.length === 0) lines.push('| — | — | none | — | — | — |')
  const caps = [q.maxTotal != null && `cap ${q.maxTotal}`, q.maxKernel != null && `kernel-verdict cap ${q.maxKernel}`].filter(Boolean).join(', ')
  lines.push(
    '',
    '### Health',
    `- \`main-red.lock\`: **${redLocked ? 'LOCKED — merges refused until verified green' : 'CLEAR'}**`,
    `- Quarantine: \`${q.total}\` total, \`${q.kernel}\` kernel (expiry < \`${KERNEL_EXPIRY_CUTOFF}\` or kernel suite)${caps ? ` · ${caps}` : ''}${q.earliest ? ` · earliest expiry \`${q.earliest}\` (${q.earliestCount} case${q.earliestCount === 1 ? '' : 's'})` : ''}`,
  )
  return lines.join('\n')
}

/** Collect, render, and atomically rewrite the fenced block. Returns `{ out, wrote }`. */
export async function syncPriorities(opts = {}) {
  const out = opts.out ?? defaultPaths().out
  const data = await collect(opts)
  let existing = ''
  try {
    existing = readFileSync(out, 'utf8')
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err
  }
  const next = replaceLiveBlock(existing, renderLiveBlock(data))
  if (next === existing) return { out, wrote: false }
  writeFileAtomic(out, next)
  return { out, wrote: true }
}

export function parseCliArgs(argv) {
  const opts = { quiet: false }
  const flags = { '--out': 'out', '--repo': 'repo', '--registry': 'registry' }
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--quiet') opts.quiet = true
    else if (flags[argv[i]] && i + 1 < argv.length) opts[flags[argv[i]]] = resolve(argv[++i])
    else throw new Error(`unknown or incomplete argument: ${argv[i]}`)
  }
  return opts
}

async function main() {
  const started = Date.now()
  try {
    if (process.env.KOVO_PRIORITIES_SYNC === '0') return
    const opts = parseCliArgs(process.argv.slice(2))
    // Hermetic guard: a node:test child never touches the real ~/.config/kovo/priorities.md.
    if (!opts.out && !process.env.KOVO_STATE_DIR && process.env.NODE_TEST_CONTEXT) return
    const { out, wrote } = await syncPriorities(opts)
    if (!opts.quiet) process.stdout.write(`[sync-priorities] ${wrote ? 'updated' : 'unchanged'} ${out} in ${Date.now() - started}ms\n`)
  } catch (err) {
    process.stderr.write(`[sync-priorities] skipped: ${err?.message ?? err}\n`)
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) await main()
