#!/usr/bin/env node
/**
 * C8-S4 Operation-identity AST guard (parser-only, `ts.createSourceFile`, no typechecker, <1s).
 *
 * Dedup buckets, finding fingerprints, and trace-proof control / race target matching must key on the branded
 * `CanonicalOperationKey` (`src/server/protocol/operation-key.ts` -> `mintOperationKey`), never on a hand-built
 * protocol-blind `METHOD /path` string: that collapses every GraphQL mutation on `POST /graphql` and every Server
 * Action posted to one page into a single identity (wrong dedup merges, cross-matched controls, mixed race groups).
 *
 * Flags, in the watched files:
 *   - template literals that are exactly `${<method-ish>} ${<path-ish>}`;
 *   - string concatenations `<method-ish> + ' ' + <path-ish>`.
 * `<method-ish>` mentions `method`/`verb`; `<path-ish>` mentions `path`/`endpoint`/`template`/`route`/`url`.
 * A deliberate non-identity use (display text) may opt out with a same-line `// opkey-ok: <reason>` comment.
 *
 * Usage: node scripts/check-operation-identity.ts [--root <dir>] [--json] [--help]
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'

/** Files whose operation identity must flow through `mintOperationKey`. */
export const WATCHED_FILES: readonly string[] = Object.freeze([
  'src/server/core/dedup/composite-chain-dedup.ts',
  'src/server/core/dedup/finding-fingerprint.ts',
  'src/server/trace-proof-compiler.ts',
])

const METHOD_RE = /method|verb/i
const PATH_RE = /path|endpoint|template|route|url/i
const PRAGMA_RE = /\/\/\s*opkey-ok:\s*\S/

export interface OperationIdentityViolation {
  readonly file: string
  readonly line: number
  readonly kind: 'template' | 'concat'
  readonly snippet: string
}

function flattenConcat(node: ts.Expression, out: ts.Expression[]): void {
  const inner = ts.isParenthesizedExpression(node) ? node.expression : node
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    flattenConcat(inner.left, out)
    flattenConcat(inner.right, out)
  } else {
    out.push(inner)
  }
}

const isSpaceLiteral = (e: ts.Expression): boolean =>
  (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) && e.text === ' '

/** Scan one source text; `file` is used only for reporting. */
export function scanOperationIdentity(sourceText: string, file: string): OperationIdentityViolation[] {
  const sf = ts.createSourceFile(file, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const lines = sourceText.split('\n')
  const out: OperationIdentityViolation[] = []
  const report = (node: ts.Node, kind: OperationIdentityViolation['kind'], a: ts.Expression, b: ts.Expression): void => {
    if (!METHOD_RE.test(a.getText(sf)) || !PATH_RE.test(b.getText(sf))) return
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
    if (PRAGMA_RE.test(lines[line] ?? '')) return
    out.push({ file, line: line + 1, kind, snippet: node.getText(sf).replace(/\s+/g, ' ').slice(0, 120) })
  }
  const visit = (node: ts.Node): void => {
    if (ts.isTemplateExpression(node) && node.head.text === '' && node.templateSpans.length === 2
      && node.templateSpans[0]!.literal.text === ' ' && node.templateSpans[1]!.literal.text === '') {
      report(node, 'template', node.templateSpans[0]!.expression, node.templateSpans[1]!.expression)
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken
      && !(ts.isBinaryExpression(node.parent) && node.parent.operatorToken.kind === ts.SyntaxKind.PlusToken)) {
      const parts: ts.Expression[] = []
      flattenConcat(node, parts)
      for (let i = 1; i + 1 < parts.length; i += 1) {
        if (isSpaceLiteral(parts[i]!)) report(node, 'concat', parts[i - 1]!, parts[i + 1]!)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

export function checkOperationIdentity(root: string): { violations: OperationIdentityViolation[]; missing: string[] } {
  const violations: OperationIdentityViolation[] = []
  const missing: string[] = []
  for (const rel of WATCHED_FILES) {
    const abs = join(root, rel)
    if (!existsSync(abs)) { missing.push(rel); continue }
    violations.push(...scanOperationIdentity(readFileSync(abs, 'utf8'), rel))
  }
  return { violations, missing }
}

export function main(argv: readonly string[]): number {
  if (argv.includes('--help')) {
    process.stdout.write('Usage: node scripts/check-operation-identity.ts [--root <dir>] [--json]\n')
    return 0
  }
  const rootIdx = argv.indexOf('--root')
  const root = resolve(rootIdx >= 0 && argv[rootIdx + 1] ? argv[rootIdx + 1]! : process.cwd())
  const { violations, missing } = checkOperationIdentity(root)
  const ok = violations.length === 0 && missing.length === 0
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify({ ok, violations, missing }, null, 2)}\n`)
  } else {
    // A moved/renamed watched file fails closed: update WATCHED_FILES so the guard never silently stops scanning.
    for (const rel of missing) process.stderr.write(`check-operation-identity: watched file missing: ${rel}\n`)
    for (const v of violations) {
      process.stderr.write(`${v.file}:${v.line}: raw METHOD+path operation key (${v.kind}): ${v.snippet}\n`)
    }
    process.stdout.write(ok
      ? `check-operation-identity: OK (${WATCHED_FILES.length} files; identity flows through mintOperationKey)\n`
      : `check-operation-identity: FAIL (${violations.length} raw key(s), ${missing.length} missing file(s)); use mintOperationKey from src/server/protocol/operation-key.ts\n`)
  }
  return ok ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2))
}
