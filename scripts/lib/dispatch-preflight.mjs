/**
 * Prompt Path Preflight for kovo-dispatch (zero-LLM, pure + hermetic).
 *
 * Briefs often cite repo files by a stale or guessed path (`src/server/verify/receipt/proof-receipt.ts`
 * when the file is `src/server/proof-receipt.ts`), and workers then burn turns hunting for it. Before a
 * worker spawns, every backticked repo-relative path (`src/`, `scripts/`, `tests/`, `packages/`) is checked
 * against the files tracked at HEAD; each missing one whose basename uniquely (or closely) matches a
 * tracked file gets a `cited -> actual` line in an appended `## Path Preflight Notes` section (<= 15
 * entries). Globs and paths explicitly marked new/created are skipped; all-paths-exist is a zero-op.
 */

import { spawnSync } from 'node:child_process'
import { basename, dirname, extname } from 'node:path'

export const PREFLIGHT_HEADING = '## Path Preflight Notes'
export const MAX_PREFLIGHT_NOTES = 15
const ROOT_RE = /^(?:src|scripts|tests|packages)\/[A-Za-z0-9._@+\-/[\]()]+$/
const NEW_MARK_RE = /\b(?:new|create[sd]?|creating)\b/i
const TRAILING_RE = /(?::\d+(?:[:-]\d+)?|[.,;:)]+)$/

/** Backticked repo-relative file paths cited in `prompt` -> [{ path, line }] (deduped, globs dropped). */
export function extractCitedPaths(prompt) {
  const out = new Map()
  for (const line of String(prompt).split('\n')) {
    for (const m of line.matchAll(/`([^`\n]+)`/g)) {
      for (let tok of m[1].split(/\s+/)) {
        tok = tok.replace(/^['"(]+/, '').replace(/['"]+$/, '')
        while (TRAILING_RE.test(tok)) tok = tok.replace(TRAILING_RE, '')
        if (!ROOT_RE.test(tok) || tok.includes('*') || tok.includes('..')) continue
        const isNew = NEW_MARK_RE.test(line)
        const prev = out.get(tok)
        out.set(tok, { path: tok, line, isNew: Boolean(prev?.isNew || isNew) })
      }
    }
  }
  return [...out.values()]
}

const segments = p =>
  dirname(p)
    .split('/')
    .filter(s => s && s !== '.')
const stem = p => basename(p, extname(p))

/** Shared directory segments (order-free) between two paths. */
function closeness(a, b) {
  const sb = new Set(segments(b))
  return segments(a).filter(s => sb.has(s)).length
}

/** Pick the single best candidate (unique, or uniquely closest by shared dir segments); else null. */
function pickClosest(cited, candidates) {
  if (candidates.length === 1) return candidates[0]
  if (candidates.length === 0) return null
  const scored = candidates.map(c => ({ c, s: closeness(cited, c) })).sort((x, y) => y.s - x.s)
  return scored[0].s > 0 && scored[0].s > scored[1].s ? scored[0].c : null
}

/** Build basename + stem indexes once per tracked-file list. */
export function indexTrackedFiles(tracked) {
  const files = new Set(tracked)
  const dirs = new Set()
  const byBase = new Map()
  const byStem = new Map()
  for (const f of tracked) {
    for (let d = dirname(f); d && d !== '.'; d = dirname(d)) dirs.add(d)
    const push = (m, k) => (m.get(k) ?? m.set(k, []).get(k)).push(f)
    push(byBase, basename(f))
    push(byStem, `${dirname(f).split('/')[0]}:${stem(f)}`)
  }
  return { files, dirs, byBase, byStem }
}

/** `cited` -> the tracked file it most likely means, or null (exists / unknown / ambiguous). */
export function resolveCitedPath(cited, index) {
  const clean = cited.replace(/\/+$/, '')
  if (index.files.has(clean) || index.dirs.has(clean)) return null
  if (cited.endsWith('/')) return null
  const byBase = pickClosest(clean, index.byBase.get(basename(clean)) ?? [])
  if (byBase) return byBase
  // Same root + stem, different extension (`.ts` cited, `.mjs` tracked).
  return pickClosest(clean, index.byStem.get(`${clean.split('/')[0]}:${stem(clean)}`) ?? [])
}

/** [{ cited, actual }] for every resolvable missing citation (capped at MAX_PREFLIGHT_NOTES). */
export function preflightPromptPaths(prompt, tracked) {
  if (!tracked || tracked.length === 0) return []
  const index = tracked.files instanceof Set ? tracked : indexTrackedFiles(tracked)
  const notes = []
  for (const { path, isNew } of extractCitedPaths(prompt)) {
    if (isNew) continue
    const actual = resolveCitedPath(path, index)
    if (actual && actual !== path) notes.push({ cited: path, actual })
    if (notes.length >= MAX_PREFLIGHT_NOTES) break
  }
  return notes
}

/** The appended section text ('' when there is nothing to note). */
export function formatPreflightNotes(notes) {
  if (notes.length === 0) return ''
  const lines = notes.map(n => `- \`${n.cited}\` -> \`${n.actual}\``)
  return [
    PREFLIGHT_HEADING,
    'Cited paths not tracked at HEAD, with the tracked file they most likely mean:',
    ...lines,
  ].join('\n')
}

/** `{ prompt, notes }`: prompt with the notes section appended (unchanged when there are none). */
export function applyPathPreflight(prompt, tracked) {
  if (String(prompt).includes(PREFLIGHT_HEADING)) return { prompt, notes: [] }
  const notes = preflightPromptPaths(prompt, tracked)
  if (notes.length === 0) return { prompt, notes }
  const sep = prompt.endsWith('\n') ? '\n' : '\n\n'
  return { prompt: `${prompt}${sep}${formatPreflightNotes(notes)}\n`, notes }
}

/** Files tracked at HEAD in `repoRoot` ([] when git fails: the preflight degrades to a zero-op). */
export function listTrackedFiles(repoRoot, spawn = spawnSync) {
  const r = spawn('git', ['-C', repoRoot, 'ls-tree', '-r', '--name-only', 'HEAD'], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0 || typeof r.stdout !== 'string') return []
  return r.stdout.split('\n').filter(Boolean)
}
