#!/usr/bin/env node
/**
 * Changed-files-only oxfmt gate: stops NEW line packing with zero big-bang reformat churn.
 *
 * Eligible = changed .ts/.tsx/.mts/.cts/.js/.mjs/.cjs under src/ scripts/ worker/ tests/, minus
 * src/server/kernel/**, scripts/kernel-manifest.json files, parity corpus and cassettes. Tiers:
 *   canonical: new files + files ALREADY oxfmt-canonical on base (all with --strict) -> full
 *     `oxfmt --list-different` (monotone ratchet; only ~3% of the tree is canonical today).
 *   legacy: the rest -> every ADDED line must be <=140 chars, unless it is an import/export-from,
 *     comment or URL line, its code (string/template/regex/JSX-text contents and `//` tails
 *     masked) fits in 100 chars, or it already exists on base (moved/re-indented line).
 *
 * Usage: node scripts/check-oxfmt-changed.mjs [--base <ref>] [--staged|--working]
 *          [--files a,b] [--write] [--strict] [--json]
 * --base: diffs against merge-base(<ref>, HEAD); default main -> origin/main -> HEAD~1. Default
 * range HEAD vs base; --staged index; --working / --files working tree (+ untracked for --working).
 * --write formats the canonical tier only (legacy files are never reformatted).
 * Exit: 0 clean or nothing to check, 1 violations, 2 usage/tooling error.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const MAX_ADDED_LINE = 140
export const PRINT_WIDTH = 100
const SELF_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ELIGIBLE_RE = /^(?:src|scripts|worker|tests)\/(?!.*node_modules\/).*\.(?:[mc]?[jt]s|tsx)$/
const EXCLUDED_RE = /^(?:src\/server\/kernel|tests\/parity\/corpus|tests\/sim\/cassettes)\//
const DIFF_U0 = 'diff -U0 --no-color --no-ext-diff --src-prefix=a/ --dst-prefix=b/ -M'.split(' ')
const EXEMPT_LINE_RE = /^(?:import\b|export\s.*\bfrom\s|\/\/|\/\*|\*)|https?:\/\//

const GIT_IO = { encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] }
const git = (root, args) =>
  execFileSync('git', ['-c', 'core.quotepath=false', ...args], { cwd: root, ...GIT_IO })
const gitOk = (root, args) => {
  try {
    return git(root, args).trim()
  } catch {
    return ''
  }
}

export function parseArgs(argv) {
  const o = { base: '', files: null, write: false, json: false, strict: false, mode: 'head' }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--write' || a === '--json' || a === '--strict') o[a.slice(2)] = true
    else if (a === '--staged' || a === '--working') o.mode = a.slice(2)
    else if (a === '--base' && argv[i + 1]) o.base = argv[++i]
    else if (a === '--files' && argv[i + 1]) o.files = argv[++i].split(',').filter(Boolean)
    else throw new Error(`unknown or incomplete option: ${a}`)
  }
  if (o.files) o.mode = 'working'
  return o
}
const RANGE = { head: b => [b, 'HEAD'], staged: b => ['--cached', b], working: b => [b] }

function resolveBase(root, explicit) {
  for (const ref of explicit ? [explicit] : ['main', 'origin/main', 'HEAD~1']) {
    const sha = gitOk(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    if (sha) return gitOk(root, ['merge-base', sha, 'HEAD']) || sha
    if (explicit) throw new Error(`--base ${explicit} does not resolve to a commit`)
  }
  return ''
}

/** -> [{ path, basePath | null }] ; basePath null = new file. */
function changedFiles(root, base, o) {
  if (o.files) {
    return o.files.map(path => {
      const onBase = gitOk(root, ['cat-file', '-t', `${base}:${path}`]) === 'blob'
      return { path, basePath: onBase ? path : null }
    })
  }
  const tok = git(root, ['diff', '--name-status', '-z', '-M', ...RANGE[o.mode](base)]).split('\0')
  const out = []
  for (let i = 0; i < tok.length - 1;) {
    const st = tok[i++]
    if (st[0] === 'R' || st[0] === 'C') out.push({ basePath: tok[i++], path: tok[i++] })
    else if (st[0] === 'A') out.push({ path: tok[i++], basePath: null })
    else if (st[0] === 'D') i++
    else out.push({ path: tok[i], basePath: tok[i++] })
  }
  if (o.mode === 'working') {
    for (const p of git(root, ['ls-files', '-z', '--others', '--exclude-standard']).split('\0')) {
      if (p) out.push({ path: p, basePath: null })
    }
  }
  return out
}

export const isEligible = (path, kernel) =>
  ELIGIBLE_RE.test(path) && !EXCLUDED_RE.test(path) && !kernel.has(path)

function runOxfmt(env, args, cwd) {
  const r = spawnSync(env.bin, [...env.flags, ...args], { cwd, ...GIT_IO, stdio: 'pipe' })
  return { code: r.status ?? 2, out: `${r.stdout ?? ''}${r.stderr ?? ''}`, err: r.error }
}

/** Paths oxfmt reports as different or unparsable (it echoes the relative paths we pass). */
function nonCanonical(env, rels, cwd) {
  if (rels.length === 0) return new Set()
  const r = runOxfmt(env, ['--list-different', ...rels], cwd)
  const bad = new Set(rels.filter(p => r.out.split('\n').includes(p) || r.out.includes(`[${p}:`)))
  if (r.err || (r.code !== 0 && bad.size === 0)) throw new Error(`oxfmt failed: ${r.err ?? r.out}`)
  return bad
}

function baseCanonical(root, env, base, files) {
  const tmp = mkdtempSync(join(tmpdir(), 'oxfmt-base-'))
  try {
    const rels = files.map((f, i) => {
      const rel = `f${i}/${basename(f.basePath)}`
      mkdirSync(join(tmp, `f${i}`))
      writeFileSync(join(tmp, rel), git(root, ['show', `${base}:${f.basePath}`]))
      return rel
    })
    const bad = nonCanonical(env, rels, tmp)
    return new Set(files.filter((_, i) => !bad.has(rels[i])).map(f => f.path))
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** Added lines per path from a `-U0` diff (working tree for --files/--working). */
function addedLines(root, base, o, paths) {
  const diff = git(root, [...DIFF_U0, ...RANGE[o.mode](base), '--', ...paths])
  const byPath = new Map()
  let cur = null
  let line = 0
  for (const l of diff.split('\n')) {
    if (l.startsWith('+++ ')) cur = l === '+++ /dev/null' ? null : l.slice(6)
    else if (l.startsWith('@@')) line = Number(/\+(\d+)/.exec(l)?.[1] ?? 0)
    else if (cur && l.startsWith('+')) {
      if (!byPath.has(cur)) byPath.set(cur, [])
      byPath.get(cur).push({ line: line++, text: l.slice(1) })
    }
  }
  return byPath
}

/** Per-char mask of string/template/regex/JSX-text contents (lazy-loaded TypeScript parser). */
async function literalMask(path, text) {
  const ts = (await import('typescript')).default
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true)
  const mask = new Uint8Array(text.length)
  const visit = node => {
    const k = node.kind
    const s = node.getStart(sf) + 1
    if ((ts.isLiteralKind(k) || ts.isTemplateLiteralKind(k)) && k !== ts.SyntaxKind.NumericLiteral)
      mask.fill(1, s, Math.max(s, node.end - 1))
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return mask
}

async function legacyViolations(root, base, o, legacy) {
  const out = []
  const paths = legacy.map(f => f.path)
  const added = addedLines(root, base, o, paths)
  for (const f of legacy) {
    const long = (added.get(f.path) ?? []).filter(
      a => a.text.length > MAX_ADDED_LINE && !EXEMPT_LINE_RE.test(a.text.trim()),
    )
    if (long.length === 0) continue
    // The text the added-line numbers refer to: working tree, index or HEAD blob.
    const text =
      o.mode === 'working'
        ? readFileSync(join(root, f.path), 'utf8')
        : git(root, ['show', `${o.mode === 'staged' ? '' : 'HEAD'}:${f.path}`])
    // A long line is a move (exempt) only if it occurs no more often now than on base.
    const keys = new Set(long.map(l => l.text.trim()))
    const count = (src, m = new Map()) => {
      for (const k of src.split('\n').map(l => l.trim()))
        if (keys.has(k)) m.set(k, (m.get(k) ?? 0) + 1)
      return m
    }
    const before = count(git(root, ['show', `${base}:${f.basePath}`]))
    const now = count(text)
    const starts = [0]
    for (let i = 0; i < text.length; i++) if (text[i] === '\n') starts.push(i + 1)
    const mask = await literalMask(f.path, text)
    for (const a of long) {
      if ((now.get(a.text.trim()) ?? 0) <= (before.get(a.text.trim()) ?? 0)) continue
      let code = 0
      for (let i = 0, p = starts[a.line - 1]; i < a.text.length; i++, p++) {
        if (mask[p]) continue
        if (a.text.startsWith('//', i)) break
        code++
      }
      if (code > PRINT_WIDTH) out.push({ path: f.path, line: a.line, length: a.text.length, code })
    }
  }
  return out
}

export async function main(argv = process.argv.slice(2)) {
  const report = (r, code) => {
    console.log(argv.includes('--json') ? JSON.stringify({ ...r, ok: !code }, null, 2) : r.note)
    return code
  }
  try {
    const o = parseArgs(argv)
    const root = gitOk(process.cwd(), ['rev-parse', '--show-toplevel']) || process.cwd()
    const base = resolveBase(root, o.base)
    if (!base) return report({ note: 'oxfmt-changed: no base ref resolvable; nothing to check' }, 0)
    const pick = rel => (existsSync(join(root, rel)) ? join(root, rel) : join(SELF_ROOT, rel))
    const mf = join(root, 'scripts/kernel-manifest.json')
    const kernel = new Set(existsSync(mf) ? JSON.parse(readFileSync(mf, 'utf8')).files : [])
    const files = changedFiles(root, base, o).filter(
      f => isEligible(f.path, kernel) && existsSync(join(root, f.path)),
    )
    if (files.length === 0)
      return report({ base, note: 'oxfmt-changed: 0 eligible changed files' }, 0)
    const flags = ['-c', pick('.oxfmtrc.json'), '--no-error-on-unmatched-pattern']
    const env = { bin: pick('node_modules/.bin/oxfmt'), flags }
    const modified = files.filter(f => f.basePath)
    const clean = o.strict
      ? new Set(files.map(f => f.path))
      : baseCanonical(root, env, base, modified)
    const canonical = files.filter(f => !f.basePath || clean.has(f.path)).map(f => f.path)
    const legacy = files.filter(f => f.basePath && !clean.has(f.path))
    if (o.write && canonical.length > 0) runOxfmt(env, ['--write', ...canonical], root)
    const failures = [...nonCanonical(env, canonical, root)].map(path => ({ path }))
    failures.push(...(await legacyViolations(root, base, o, legacy)))
    const why = f =>
      f.line
        ? `${f.line}: added line is ${f.length} chars (${f.code} code), wrap to <=${MAX_ADDED_LINE}`
        : ' not oxfmt-canonical (new or already-clean file): npm run fmt:write'
    const lines = [`oxfmt-changed: ${canonical.length} canonical + ${legacy.length} legacy file(s)`]
    lines.push(...failures.map(f => `  FAIL ${f.path}:${why(f)}`))
    if (failures.length === 0) lines[0] += ': OK'
    const r = { base, canonical, legacy: legacy.map(f => f.path), failures, note: lines.join('\n') }
    return report(r, failures.length ? 1 : 0)
  } catch (err) {
    console.error(`oxfmt-changed: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main()
}
