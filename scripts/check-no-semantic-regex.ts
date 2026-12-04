#!/usr/bin/env node
/**
 * Semantic-Regex Ban + Monotonic Ratchet (Council 6 Phase 1, Move 3).
 *
 * Fast (<1.5s), parser-only (`ts.createSourceFile`, no typechecker) AST scan over `src/server/**\/*.ts`
 * (excluding `*.test.ts` / `*.spec.ts` / `*.d.ts`). Authorization semantics must come from structure
 * (CFG, AST, receipts), never from matching app vocabulary (`admin`, `owner`, `tenant`, ...) with regexes or
 * word lists: a renamed guard / cookie / role defeats every such shortcut. Four invariants:
 *
 *   - `NO-SEMANTIC-REGEX` — a regex literal or `RegExp(...)` / `new RegExp(...)` whose pattern contains
 *     >= 2 distinct stems of the locked `SEMANTIC_LEXICON`. Identifier / string arguments of `RegExp(...)` are
 *     resolved through same-file `const` initializers (bounded depth) so building the pattern elsewhere in the
 *     file does not launder it.
 *   - `NO-SEMANTIC-WORDLIST-MATCHER` (anti-laundering) — an array literal (incl. `new Set([...])` /
 *     `new Map([...])` payloads) holding >= 4 string literals, or a `'a b c d'.split(...)` string, whose words
 *     carry >= 3 distinct lexicon stems (`CATEGORY_TOKENS`, `AUTH_CHECK_TOKENS`, ...).
 *   - `MONOTONIC-RATCHET` — per-file, per-rule counts are compared against `scripts/semantic-regex-ratchet.json`:
 *     a file absent from the ratchet must have 0 violations; a count above its baseline fails. Decreases pass
 *     (lower the baseline with `--update-baseline`).
 *   - `TOMBSTONE` — retired identifiers (`tombstones` in the ratchet JSON) may never reappear as an identifier,
 *     property name, or string literal anywhere in the scanned tree. Absolute, never ratcheted.
 *
 * Exemption: a regex / word list tagged `// @syntactic-regex: <rfc|wire-grammar|canary|redaction|lexer>` (same
 * line or the contiguous comment block directly above) is exempt ONLY inside `SYNTACTIC_ALLOWLIST` (codec,
 * redaction, lexer, and grammar-only files). The tag is ignored (and reported in the reason) anywhere else.
 *
 * Usage:
 *   node scripts/check-no-semantic-regex.ts [--root <repo>] [--baseline <file>] [--json]
 *   node scripts/check-no-semantic-regex.ts --update-baseline [--force-init]
 *     `--update-baseline` rewrites the ratchet with the current counts, refusing any increase or new file
 *     unless `--force-init` (initial bootstrap only). Tombstones are preserved.
 *
 * Exit codes: 0 = PASS, 1 = violations / refused update, 2 = usage/IO error.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'

export type SemanticRuleId = 'NO-SEMANTIC-REGEX' | 'NO-SEMANTIC-WORDLIST-MATCHER'
export type SemanticInvariantId = SemanticRuleId | 'MONOTONIC-RATCHET' | 'TOMBSTONE'

/** Locked semantic lexicon. Extending it is allowed; shrinking it needs a reviewed Contract-change. */
export const SEMANTIC_LEXICON: readonly string[] = Object.freeze([
  'admin', 'owner', 'superuser', 'staff', 'member', 'guest', 'role', 'tenant', 'workspace', 'organization',
  'authorize', 'forbidden', 'unauthorized', 'permission', 'policy', 'ability', 'guard', 'billing', 'wallet',
  'invoice', 'payout', 'subscription', 'callback', 'locale', 'consent', 'session', 'cookie',
])

/** Incidental English words that merely contain a stem (`remember` ⊃ `member`). Removed before stem search. */
const INCIDENTAL_WORDS: readonly string[] = Object.freeze([
  'remember', 'availability', 'probability', 'reliability', 'durability', 'readability', 'stability',
  'suitability', 'usability', 'variability', 'scalability', 'portability', 'observability', 'guardian', 'parole',
])

export const SYNTACTIC_TAG_KINDS: ReadonlySet<string> = new Set(['rfc', 'wire-grammar', 'canary', 'redaction', 'lexer'])

/** `src/server`-relative files / directory prefixes where a `@syntactic-regex` tag is honoured. */
export const SYNTACTIC_ALLOWLIST_DIRS: readonly string[] = Object.freeze(['core/', 'protocol/codecs/'])
export const SYNTACTIC_ALLOWLIST_FILES: ReadonlySet<string> = new Set([
  'redact.ts',
  'boundary/egress/sanitizer.ts',
  'safe-regex.ts',
  'discovery/audit/guard-body-liveness.ts',
])

export const MIN_REGEX_STEMS = 2
export const MIN_WORDLIST_STRINGS = 4
export const MIN_WORDLIST_STEMS = 3
const MAX_CONST_RESOLVE_DEPTH = 4
const TAG_RE = /@syntactic-regex:\s*([a-z-]+)/

export interface Tombstone {
  readonly identifier: string
  readonly reason: string
}

export interface SemanticRatchet {
  readonly version: 1
  readonly description?: string
  readonly tombstones: readonly Tombstone[]
  /** `src/server`-relative POSIX path -> per-rule violation count (only non-zero rules / files listed). */
  readonly files: Readonly<Record<string, Readonly<Partial<Record<SemanticRuleId, number>>>>>
}

export interface SemanticViolation {
  readonly invariant: SemanticInvariantId
  /** `src/server`-relative POSIX path. */
  readonly file: string
  readonly line: number
  readonly stems: readonly string[]
  readonly reason: string
}

export interface SemanticCheckReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  /** Every rule-1/rule-2 hit (ratcheted ones included). */
  readonly hits: readonly SemanticViolation[]
  /** Failing violations: ratchet overruns, new-file hits, tombstones. */
  readonly violations: readonly SemanticViolation[]
  readonly counts: Readonly<Record<string, Partial<Record<SemanticRuleId, number>>>>
  /** Files whose current count is below the baseline (ratchet can be lowered). */
  readonly lowerable: readonly string[]
  readonly durationMs: number
}

// ---------------------------------------------------------------------------------------------------------------
// Stem extraction
// ---------------------------------------------------------------------------------------------------------------

/**
 * Normalizes regex source so syntax cannot split a word: group openers / closers vanish (`adm(?:in)` -> `admin`),
 * two-case single-letter classes collapse (`[Aa]dmin` -> `admin`), escapes (`\b`, `\s`, `\w`, ...) become separators.
 */
function normalizeRegexSource(source: string): string {
  return source
    .replace(/\\[bBdDsSwWnrtfv]/g, ' ')
    .replace(/\[([A-Za-z])([A-Za-z])\]/g, (m, a: string, b: string) => (a.toLowerCase() === b.toLowerCase() ? a : m))
    .replace(/\(\?(?:[:=!]|<[=!]|<[A-Za-z_]\w*>)?/g, '')
    .replace(/[()]/g, '')
    .replace(/\\(.)/g, '$1')
}

/** Distinct lexicon stems carried by free text (camelCase / snake / kebab split, case-insensitive substring per word). */
export function semanticStems(text: string): string[] {
  const found = new Set<string>()
  const words = text.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/)
  for (let word of words) {
    if (word.length < 4) continue
    for (const incidental of INCIDENTAL_WORDS) if (word.includes(incidental)) word = word.split(incidental).join(' ')
    for (const stem of SEMANTIC_LEXICON) if (word.includes(stem)) found.add(stem)
  }
  return [...found].sort()
}

export const regexSemanticStems = (source: string): string[] => semanticStems(normalizeRegexSource(source))

// ---------------------------------------------------------------------------------------------------------------
// AST scan
// ---------------------------------------------------------------------------------------------------------------

export function isSyntacticAllowlisted(rel: string): boolean {
  return SYNTACTIC_ALLOWLIST_FILES.has(rel) || SYNTACTIC_ALLOWLIST_DIRS.some(dir => rel.startsWith(dir))
}

function syntacticTagOf(lines: readonly string[], line0: number): string | null {
  const same = TAG_RE.exec(lines[line0] ?? '')
  if (same) return same[1]!
  for (let k = line0 - 1; k >= 0 && k >= line0 - 6; k -= 1) {
    const t = (lines[k] ?? '').trim()
    if (!/^(?:\/\/|\/\*|\*)/.test(t)) break
    const m = TAG_RE.exec(t)
    if (m) return m[1]!
  }
  return null
}

const isRegExpCallee = (expr: ts.Expression): boolean =>
  (ts.isIdentifier(expr) && expr.text === 'RegExp') ||
  (ts.isPropertyAccessExpression(expr) && expr.name.text === 'RegExp' && ts.isIdentifier(expr.expression) && /^(?:globalThis|window|global)$/.test(expr.expression.text))

function stringLikeText(node: ts.Node): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
  return null
}

/** Collects every string fragment reachable from `node`, following same-file `const` initializers (bounded). */
function collectPatternText(node: ts.Node, consts: ReadonlyMap<string, ts.Expression>, depth: number, out: string[]): void {
  const s = stringLikeText(node)
  if (s !== null) { out.push(s); return }
  if (ts.isRegularExpressionLiteral(node)) { out.push(node.text); return }
  if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) { out.push(node.text); return }
  if (ts.isIdentifier(node)) {
    const init = consts.get(node.text)
    if (init && depth < MAX_CONST_RESOLVE_DEPTH) collectPatternText(init, consts, depth + 1, out)
    return
  }
  if (ts.isPropertyAccessExpression(node)) {
    // `X.source` / `X.flags` on a resolvable const: follow the receiver only.
    collectPatternText(node.expression, consts, depth, out)
    return
  }
  ts.forEachChild(node, child => collectPatternText(child, consts, depth, out))
}

function collectConsts(sf: ts.SourceFile): Map<string, ts.Expression> {
  const consts = new Map<string, ts.Expression>()
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const) !== 0) {
      for (const decl of node.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer && !consts.has(decl.name.text)) consts.set(decl.name.text, decl.initializer)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return consts
}

/** Words of a string-literal word list (array elements, or a `'a b c'.split(...)` receiver). */
function wordlistStrings(node: ts.Node): string[] | null {
  if (ts.isArrayLiteralExpression(node)) {
    const strings: string[] = []
    for (const el of node.elements) {
      // `new Map([['admin', 1], ...])` entries: the key string counts as a word.
      const s = stringLikeText(ts.isArrayLiteralExpression(el) && el.elements.length > 0 ? el.elements[0]! : el)
      if (s !== null) strings.push(s)
    }
    return strings.length >= MIN_WORDLIST_STRINGS ? strings : null
  }
  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'split') {
    const s = stringLikeText(node.expression.expression)
    if (s === null) return null
    const parts = s.split(/[\s,|;]+/).filter(Boolean)
    return parts.length >= MIN_WORDLIST_STRINGS ? parts : null
  }
  return null
}

export interface ScanOptions {
  /** `src/server`-relative path used for allowlisting and reporting. */
  readonly rel: string
  readonly tombstones?: readonly Tombstone[]
}

/** Rule-1/rule-2 hits and tombstone violations for one source file. */
export function scanSemanticSource(source: string, opts: ScanOptions): { hits: SemanticViolation[]; tombstones: SemanticViolation[] } {
  const { rel } = opts
  // No parent links needed (`getStart(sf)` is parent-free): ~40% faster parse keeps the gate under 1.5s.
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const lines = source.split('\n')
  const allowlisted = isSyntacticAllowlisted(rel)
  // Per-node tombstone lookups only for files whose raw text mentions a retired identifier at all.
  const tombstoneIds = new Map((opts.tombstones ?? []).filter(t => source.includes(t.identifier)).map(t => [t.identifier, t.reason]))
  let consts: Map<string, ts.Expression> | null = null
  const hits: SemanticViolation[] = []
  const tombstones: SemanticViolation[] = []

  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
  const report = (invariant: SemanticRuleId, node: ts.Node, stems: string[], what: string): void => {
    const line0 = lineOf(node)
    const tag = syntacticTagOf(lines, line0)
    if (tag !== null && SYNTACTIC_TAG_KINDS.has(tag) && allowlisted) return
    const tagNote = tag === null
      ? ''
      : !SYNTACTIC_TAG_KINDS.has(tag)
        ? ` (tag '@syntactic-regex: ${tag}' is not a recognised kind)`
        : ' (@syntactic-regex tags are honoured only in allowlisted codec / redaction / lexer files)'
    hits.push({
      invariant,
      file: rel,
      line: line0 + 1,
      stems,
      reason: `${what} matches semantic vocabulary [${stems.join(', ')}]; derive authorization semantics from structure, not names${tagNote}`,
    })
  }

  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node)) {
      const body = node.text.slice(1, node.text.lastIndexOf('/'))
      const stems = regexSemanticStems(body)
      if (stems.length >= MIN_REGEX_STEMS) report('NO-SEMANTIC-REGEX', node, stems, 'regex literal')
    } else if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && isRegExpCallee(node.expression)) {
      const arg = node.arguments?.[0]
      if (arg) {
        consts ??= collectConsts(sf)
        const parts: string[] = []
        collectPatternText(arg, consts, 0, parts)
        const stems = regexSemanticStems(parts.join(' '))
        if (stems.length >= MIN_REGEX_STEMS) report('NO-SEMANTIC-REGEX', node, stems, 'RegExp(...) construction')
      }
    } else {
      const words = wordlistStrings(node)
      if (words !== null) {
        const stems = semanticStems(words.join(' '))
        if (stems.length >= MIN_WORDLIST_STEMS) report('NO-SEMANTIC-WORDLIST-MATCHER', node, stems, `string word list (${words.length} entries)`)
      }
    }
    if (tombstoneIds.size > 0) {
      const text = ts.isIdentifier(node) || ts.isPrivateIdentifier(node) ? node.text : stringLikeText(node)
      const reason = text === null ? undefined : tombstoneIds.get(text.replace(/^#/, ''))
      if (reason !== undefined) {
        tombstones.push({
          invariant: 'TOMBSTONE',
          file: rel,
          line: lineOf(node) + 1,
          stems: [],
          reason: `retired identifier '${text}' must not be reintroduced: ${reason}`,
        })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { hits, tombstones }
}

// ---------------------------------------------------------------------------------------------------------------
// Tree walk + ratchet
// ---------------------------------------------------------------------------------------------------------------

const SKIP_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/i

function collectTsFiles(dirPath: string, relPrefix: string, out: string[]): void {
  let entries
  try {
    entries = readdirSync(dirPath, { withFileTypes: true })
  } catch {
    return
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const rel = `${relPrefix}${entry.name}`
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules') continue
      collectTsFiles(join(dirPath, entry.name), `${rel}/`, out)
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !SKIP_FILE_RE.test(entry.name)) {
      out.push(rel)
    }
  }
}

export const DEFAULT_BASELINE_REL = 'scripts/semantic-regex-ratchet.json'
export const EMPTY_RATCHET: SemanticRatchet = Object.freeze({ version: 1, tombstones: [], files: {} })

export function loadRatchet(path: string): SemanticRatchet | null {
  if (!existsSync(path)) return null
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<SemanticRatchet>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`malformed semantic regex ratchet: ${path}`)
  }
  return { version: 1, description: parsed.description, tombstones: Array.isArray(parsed.tombstones) ? parsed.tombstones : [], files: parsed.files }
}

const RULES: readonly SemanticRuleId[] = ['NO-SEMANTIC-REGEX', 'NO-SEMANTIC-WORDLIST-MATCHER']

export function runSemanticRegexCheck(root: string, ratchet: SemanticRatchet): SemanticCheckReport {
  const started = Date.now()
  const serverDir = join(resolve(root), 'src', 'server')
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const hits: SemanticViolation[] = []
  const violations: SemanticViolation[] = []
  const counts: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of files) {
    const source = readFileSync(join(serverDir, rel), 'utf8')
    const res = scanSemanticSource(source, { rel, tombstones: ratchet.tombstones })
    violations.push(...res.tombstones)
    if (res.hits.length === 0) continue
    hits.push(...res.hits)
    const perRule: Partial<Record<SemanticRuleId, number>> = {}
    for (const hit of res.hits) perRule[hit.invariant as SemanticRuleId] = (perRule[hit.invariant as SemanticRuleId] ?? 0) + 1
    counts[rel] = perRule
  }
  const lowerable: string[] = []
  for (const [rel, perRule] of Object.entries(counts)) {
    const base = ratchet.files[rel]
    for (const rule of RULES) {
      const cur = perRule[rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur <= allowed) continue
      const fileHits = hits.filter(h => h.file === rel && h.invariant === rule)
      const header = base === undefined
        ? `new file ${rel} has ${cur} ${rule} violation(s); files absent from the ratchet must have 0`
        : `${rel} ${rule} count rose ${allowed} -> ${cur}; the ratchet only moves down`
      violations.push({ invariant: 'MONOTONIC-RATCHET', file: rel, line: fileHits[0]?.line ?? 1, stems: [], reason: header })
      violations.push(...fileHits)
    }
  }
  for (const [rel, base] of Object.entries(ratchet.files)) {
    if (RULES.some(rule => (counts[rel]?.[rule] ?? 0) < (base[rule] ?? 0))) lowerable.push(rel)
  }
  return {
    ok: violations.length === 0,
    root: resolve(root),
    filesScanned: files.length,
    hits,
    violations,
    counts,
    lowerable: lowerable.sort(),
    durationMs: Date.now() - started,
  }
}

/**
 * Next ratchet from the current counts. Without `forceInit`, any count above the baseline (or a new file with hits)
 * is refused and listed in `refused`; decreases and deletions always apply.
 */
export function nextRatchet(prev: SemanticRatchet, counts: SemanticCheckReport['counts'], forceInit: boolean): { ratchet: SemanticRatchet; refused: string[] } {
  const refused: string[] = []
  const files: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of Object.keys(counts).sort()) {
    const base = prev.files[rel]
    const entry: Partial<Record<SemanticRuleId, number>> = {}
    for (const rule of RULES) {
      const cur = counts[rel]![rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur > allowed && !forceInit) {
        refused.push(`${rel} ${rule} ${allowed} -> ${cur}`)
        if (allowed > 0) entry[rule] = allowed
        continue
      }
      if (cur > 0) entry[rule] = cur
    }
    if (Object.keys(entry).length > 0) files[rel] = entry
  }
  return {
    ratchet: {
      version: 1,
      description: prev.description ?? 'Generated by scripts/check-no-semantic-regex.ts --update-baseline. Counts only move down.',
      tombstones: prev.tombstones,
      files,
    },
    refused,
  }
}

/** Stable JSON with one line per file entry (small, reviewable diffs when the ratchet moves down). */
export function serializeRatchet(ratchet: SemanticRatchet): string {
  const head = JSON.stringify({ version: ratchet.version, description: ratchet.description, tombstones: ratchet.tombstones }, null, 2)
  const entries = Object.keys(ratchet.files).sort().map(rel => `    ${JSON.stringify(rel)}: ${JSON.stringify(ratchet.files[rel]).replace(/,"/g, ', "').replace(/":/g, '": ')}`)
  const files = entries.length === 0 ? '{}' : `{\n${entries.join(',\n')}\n  }`
  return `${head.slice(0, -2)},\n  "files": ${files}\n}\n`
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log('usage: node scripts/check-no-semantic-regex.ts [--root <repo>] [--baseline <file>] [--json] [--update-baseline [--force-init]]')
    return 0
  }
  const valueOf = (flag: string): string | undefined => {
    const i = args.indexOf(flag)
    return i >= 0 ? args[i + 1] : undefined
  }
  const root = resolve(valueOf('--root') ?? process.cwd())
  const baselinePath = resolve(root, valueOf('--baseline') ?? DEFAULT_BASELINE_REL)
  const json = args.includes('--json')
  const update = args.includes('--update-baseline')
  const forceInit = args.includes('--force-init')
  if (!existsSync(join(root, 'src', 'server')) || !statSync(join(root, 'src', 'server')).isDirectory()) {
    console.error(`check-no-semantic-regex: src/server not found under ${root}`)
    return 2
  }
  let ratchet: SemanticRatchet | null
  try {
    ratchet = loadRatchet(baselinePath)
  } catch (err) {
    console.error(`check-no-semantic-regex: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  if (ratchet === null && !(update && forceInit)) {
    console.error(`check-no-semantic-regex: ratchet ${baselinePath} missing (bootstrap with --update-baseline --force-init)`)
    return 2
  }
  const report = runSemanticRegexCheck(root, ratchet ?? EMPTY_RATCHET)

  if (update) {
    const { ratchet: next, refused } = nextRatchet(ratchet ?? EMPTY_RATCHET, report.counts, forceInit)
    if (refused.length > 0) {
      for (const r of refused.slice(0, 25)) console.error(`check-no-semantic-regex: refusing to raise ${r}`)
      if (refused.length > 25) console.error(`check-no-semantic-regex: ... and ${refused.length - 25} more`)
      console.error('check-no-semantic-regex: the ratchet only moves down (--force-init is for the initial bootstrap / reviewed file moves only)')
      return 1
    }
    const tombstoneHits = report.violations.filter(v => v.invariant === 'TOMBSTONE')
    for (const v of tombstoneHits) console.error(`${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, serializeRatchet(next))
    console.log(`check-no-semantic-regex: ratchet written (${Object.keys(next.files).length} files, ${report.hits.length} hits) -> ${baselinePath}`)
    return tombstoneHits.length > 0 ? 1 : 0
  }

  if (json) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.ok) {
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} file(s) below baseline — lower it with --update-baseline` : ''
    console.log(`check-no-semantic-regex: PASS (${report.filesScanned} files, ${report.hits.length} ratcheted hits, ${report.durationMs}ms${lower})`)
  } else {
    for (const v of report.violations) console.error(`src/server/${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
    console.error(`check-no-semantic-regex: FAIL (${report.filesScanned} files, ${report.violations.length} violation(s), ${report.durationMs}ms)`)
  }
  return report.ok ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exit(main())
}
