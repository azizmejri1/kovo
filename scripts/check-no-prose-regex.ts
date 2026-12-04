#!/usr/bin/env node
/**
 * V9 Static Prose-Regex Ban Gate (Wave B, Option 7).
 *
 * Fast (<2s), parser-only (`ts.createSourceFile`, no typechecker) AST scan over
 * `src/server/engine/` (or an explicit `--dir <path>` target) enforcing two invariants:
 *
 *   - `NO-DYNAMIC-REGEXP` — zero `new RegExp(...)` / `RegExp(...)` calls (dynamic regex
 *     construction ban; mirrors the WS-20 spirit with an absolute per-file cap of 0).
 *   - `NO-PROSE-REGEX`   — no regex method call (`.test`, `.exec`, `.match`, `.matchAll`,
 *     `.search`, `.replace`, `.replaceAll`) whose receiver or first argument is a property
 *     access named `title`, `hypothesis`, `prompt`, or `summary` (e.g. `/x/.test(f.title)`,
 *     `f.hypothesis.match(/y/)`, `b.prompt.replace(/z/, '')`). Prose fields are one-way
 *     rendered output in v9 — never reverse-parsed.
 *
 * Usage:
 *   node scripts/check-no-prose-regex.ts [--dir <path>] [--json] [-h|--help]
 *
 * Exit codes: 0 = PASS, 1 = violations (`file:line [INVARIANT] reason`), 2 = usage/IO error.
 */
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'

export type ProseRegexInvariantId = 'NO-DYNAMIC-REGEXP' | 'NO-PROSE-REGEX'

export interface ProseRegexViolation {
  readonly invariant: ProseRegexInvariantId
  /** Repo-relative (or `--dir`-relative) POSIX path. */
  readonly file: string
  readonly line: number
  readonly reason: string
}

export interface ProseRegexCheckReport {
  readonly ok: boolean
  readonly dir: string
  readonly filesScanned: number
  readonly violations: readonly ProseRegexViolation[]
  readonly durationMs: number
}

/** Prose fields that must never be regex-parsed (one-way rendered output only). */
export const PROSE_PROPERTY_NAMES: ReadonlySet<string> = new Set(['title', 'hypothesis', 'prompt', 'summary'])

/** Regex methods whose RECEIVER must not be a banned prose property access. */
const RECEIVER_METHODS: ReadonlySet<string> = new Set(['match', 'matchAll', 'replace', 'replaceAll', 'search'])
/** Regex methods whose FIRST ARGUMENT must not be a banned prose property access. */
const ARGUMENT_METHODS: ReadonlySet<string> = new Set(['test', 'exec'])

function bannedProsePropertyName(node: ts.Node): string | null {
  return ts.isPropertyAccessExpression(node) && PROSE_PROPERTY_NAMES.has(node.name.text) ? node.name.text : null
}

function isDynamicRegExpCall(node: ts.Node): boolean {
  if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'RegExp') return true
  return ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'RegExp'
}

/** AST walker: flags dynamic RegExp construction and regex-vs-prose method calls. */
function scanSourceFile(relFile: string, source: string, violations: ProseRegexViolation[]): void {
  const sf = ts.createSourceFile(relFile, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const visit = (node: ts.Node): void => {
    if (isDynamicRegExpCall(node)) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      violations.push({
        invariant: 'NO-DYNAMIC-REGEXP',
        file: relFile,
        line,
        reason: 'dynamic RegExp construction is banned in this directory (use static regex literals only)',
      })
    } else if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text
      const receiverProp = RECEIVER_METHODS.has(method) ? bannedProsePropertyName(node.expression.expression) : null
      const argProp = ARGUMENT_METHODS.has(method) && node.arguments.length > 0 ? bannedProsePropertyName(node.arguments[0]!) : null
      const prop = receiverProp ?? argProp
      if (prop !== null) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        violations.push({
          invariant: 'NO-PROSE-REGEX',
          file: relFile,
          line,
          reason: `regex method '.${method}(...)' targets banned prose property '.${prop}'; prose (title/hypothesis/prompt/summary) is one-way rendered output and must never be reverse-parsed`,
        })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

function collectTsFiles(dirPath: string, out: string[]): void {
  if (!existsSync(dirPath)) return
  const entries = readdirSync(dirPath, { withFileTypes: true })
  entries.sort((a, b) => (a.name < b.name ? -1 : 1))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const full = join(dirPath, entry.name)
    if (entry.isDirectory()) collectTsFiles(full, out)
    else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts') && !/(?:\.test|\.spec)\.[^./\\]+$/i.test(entry.name)) {
      out.push(full)
    }
  }
}

export function runProseRegexCheck(dir: string): ProseRegexCheckReport {
  const started = Date.now()
  const absDir = resolve(dir)
  const files: string[] = []
  collectTsFiles(absDir, files)
  const violations: ProseRegexViolation[] = []
  for (const file of files) {
    let source: string
    try {
      source = ts.sys.readFile(file) ?? ''
    } catch {
      source = ''
    }
    scanSourceFile(relative(absDir, file).split('\\').join('/') || file, source, violations)
  }
  return {
    ok: violations.length === 0,
    dir: absDir,
    filesScanned: files.length,
    violations,
    durationMs: Date.now() - started,
  }
}

export function main(): number {
  const rawArgs = process.argv.slice(2)
  if (rawArgs.includes('-h') || rawArgs.includes('--help')) {
    console.log('usage: node scripts/check-no-prose-regex.ts [--dir <path>] [--json]')
    return 0
  }
  const json = rawArgs.includes('--json')
  let dir: string | undefined
  for (let i = 0; i < rawArgs.length; i += 1) {
    if (rawArgs[i] === '--dir' && i + 1 < rawArgs.length) {
      dir = rawArgs[i + 1]!
      i += 1
    }
  }
  const repoRoot = existsSync(join(process.cwd(), 'src', 'server', 'engine')) ? process.cwd() : join(process.cwd(), '..')
  const targetDir = dir !== undefined ? resolve(dir) : join(repoRoot, 'src', 'server', 'engine')
  if (!existsSync(targetDir) || !statSync(targetDir).isDirectory()) {
    console.error(`check-no-prose-regex: target directory not found: ${targetDir}`)
    return 2
  }
  const report = runProseRegexCheck(targetDir)
  if (json) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.ok) {
    console.log(`check-no-prose-regex: PASS (${report.filesScanned} files scanned, 0 violations, ${report.durationMs}ms)`)
  } else {
    for (const violation of report.violations) {
      console.error(`${violation.file}:${violation.line} [${violation.invariant}] ${violation.reason}`)
    }
    console.error(
      `check-no-prose-regex: FAIL (${report.filesScanned} files scanned, ${report.violations.length} violation(s), ${report.durationMs}ms)`,
    )
  }
  void pathToFileURL
  return report.ok ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exit(main())
}
