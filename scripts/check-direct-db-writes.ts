#!/usr/bin/env node
/**
 * R2-12 Direct DB Writes Ratchet (`scripts/check-direct-db-writes.ts`).
 *
 * Enforces repository authority over persistence mutations in `src/server/**`:
 *  1. ZERO-TOLERANCE GATE: Zero direct writes to `findings` (either Drizzle
 *     `.db.insert/update/delete(findings)` or raw SQL `INSERT/UPDATE/DELETE` targeting
 *     `findings`) anywhere outside `store.ts`, `store-*.ts`, and `finding-codec.ts`.
 *  2. MONOTONE BASELINE RATCHET: All other direct Drizzle `.db.(insert|update|delete)(...)`
 *     writes outside `store.ts` and `store-*.ts` must stay at or below the per-file baseline
 *     (and no unlisted file may introduce direct `.db` writes).
 *  3. RAW SQL WRITE RATCHET (W0-A): raw `client|db.prepare(...)` / `client|db.exec(...)` calls whose
 *     literal SQL contains a write statement (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `CREATE`, `DROP`,
 *     `ALTER`) outside store-owned files stay at or below `BASELINE_RAW_SQL_WRITES`; calls with a
 *     NON-literal SQL argument (unverifiable, potentially a write) stay at or below
 *     `BASELINE_DYNAMIC_SQL_CALLS`. Any new raw write in an unlisted file fails immediately.
 *  4. MOVE LEDGER (W0-A): store-owned file recognition and every per-file baseline resolve through
 *     `scripts/path-moves.json` (`scripts/lib/path-aliases.ts`): ownership follows a file's lineage
 *     (`expandPathAliases`) and counts are conserved across each ledger-linked group.
 *
 * Usage:
 *   node scripts/check-direct-db-writes.ts
 *   node scripts/check-direct-db-writes.ts --json
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { aliasMatches, evaluateAliasedCountBaseline, loadRepoMoveLedger } from './lib/path-aliases.ts'
import type { AliasedCountViolation, PathMoveLedger } from './lib/path-aliases.ts'

const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', '.output', '.nitro', '.vinxi', '.tanstack', 'coverage'])
// W4-C1: `src/server/storage/repos/**` repositories are store-owned (the SQLite adapters behind kernel ports).
// C15: `src/server/storage/store-*.ts` sub-modules of the `store.ts` facade (migrations, schema) are store-owned.
const STORE_OWNED_FILE_RE =
  /^src\/server\/(?:(?:store|store-[a-z-]+|finding-codec)\.ts|storage\/(?:store-[a-z-]+\.ts|repos\/.+\.ts))$/
const TEST_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$/i

/**
 * Per-file monotone baseline of remaining non-`findings` Drizzle `.db.(insert|update|delete)` writes
 * outside `store.ts` / `store-*.ts`. Counts may only go DOWN over time.
 */
export const BASELINE_DIRECT_DB_WRITES: Readonly<Record<string, number>> = Object.freeze({
  // W2-D: relocated verbatim from src/actions.ts / src/actions-sources.ts (outside the src/server/** scan
  // scope on main) — pre-existing writes, not new ones. Follow-up: route through ProjectsRepository /
  // a model-profile repository method and drop these entries.
  'src/server/app/rpc/models.ts': 1,
  'src/server/app/rpc/sources.ts': 2,
  'src/server/boundary/auth/browser-session-auth.ts': 1,
  'src/server/boundary/custody/vault.ts': 3,
  'src/server/boundary/transport/canary-broker.ts': 3,
  'src/server/orchestration/assignments/oob-drain.ts': 1,
  'src/server/run-actor.ts': 3,
  'src/server/runtime/llm/model-settings.ts': 7,
})

/**
 * Per-file monotone baseline of raw SQL write calls (`client|db.prepare/exec` with a literal write
 * statement) outside store-owned files, measured on `main` at W0-A landing. Counts may only go DOWN.
 */
export const BASELINE_RAW_SQL_WRITES: Readonly<Record<string, number>> = Object.freeze({
  'src/server/capability-ledger.ts': 7,
  'src/server/discovery/providers/phase0-recon.ts': 1,
  'src/server/kill-switch.ts': 3,
  'src/server/lifecycle.ts': 22,
  'src/server/run-snapshot.ts': 2,
  'src/server/runtime/sandbox/container-supervisor.ts': 1,
  'src/server/storage/artifact-ttl.ts': 1,
  'src/server/storage/storage-maintenance.ts': 1,
})

/**
 * Per-file monotone baseline of raw `client|db.prepare/exec` calls whose SQL argument is NOT a literal
 * (cannot be classified read vs write) outside store-owned files. Counts may only go DOWN.
 */
export const BASELINE_DYNAMIC_SQL_CALLS: Readonly<Record<string, number>> = Object.freeze({
  'src/server/run-snapshot.ts': 4,
  'src/server/storage/storage-maintenance.ts': 2,
})

/** Receivers treated as raw SQLite handles for `prepare` / `exec` (`client`, `db`, `this.client`, `x.db!`). */
const RAW_SQL_RECEIVER_NAMES = new Set(['client', 'db'])
const SQL_WRITE_STATEMENT_RE = /^(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b/i
const SQL_CTE_WRITE_RE = /^WITH\b[\s\S]*\b(?:INSERT|UPDATE|DELETE|REPLACE)\b/i

const RAW_SQL_FINDINGS_WRITE_RE = /\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s+[`"']?findings[`"']?\b/i

export interface DirectDbWriteHit {
  file: string
  line: number
  kind: 'drizzle_findings_write' | 'raw_sql_findings_write' | 'drizzle_direct_write' | 'raw_sql_write' | 'raw_sql_dynamic'
  method: string
  target: string
}

export interface DirectDbWriteScanOptions {
  /** Move-ledger override (default: `loadRepoMoveLedger(rootDir)`). */
  moveLedger?: PathMoveLedger
  /** Baseline overrides (hermetic tests). */
  drizzleBaseline?: Readonly<Record<string, number>>
  rawSqlWriteBaseline?: Readonly<Record<string, number>>
  dynamicSqlBaseline?: Readonly<Record<string, number>>
}

export interface DirectDbWriteAuditResult {
  ok: boolean
  rootDir: string
  filesScanned: number
  findingsWriteHits: DirectDbWriteHit[]
  directDbWriteHits: DirectDbWriteHit[]
  countsByFile: Record<string, number>
  rawSqlWriteHits: DirectDbWriteHit[]
  rawSqlWriteCountsByFile: Record<string, number>
  dynamicSqlHits: DirectDbWriteHit[]
  dynamicSqlCountsByFile: Record<string, number>
  regressions: string[]
  totalDirectWrites: number
  baselineTotal: number
  totalRawSqlWrites: number
  rawSqlWriteBaselineTotal: number
  totalDynamicSqlCalls: number
  dynamicSqlBaselineTotal: number
}

function toPosix(p: string): string {
  return sep === '/' ? p : p.split(sep).join(posix.sep)
}

function collectServerTsFiles(rootDir: string): string[] {
  const serverDir = join(rootDir, 'src', 'server')
  if (!existsSync(serverDir)) return []
  const out: string[] = []
  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) continue
        walk(full)
      } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
        const rel = toPosix(relative(rootDir, full))
        if (!TEST_FILE_RE.test(rel)) out.push(rel)
      }
    }
  }
  walk(serverDir)
  return out
}

function extractTargetTableName(arg: ts.Expression | undefined, sf: ts.SourceFile): string {
  if (!arg) return '<unknown>'
  if (ts.isIdentifier(arg)) return arg.text
  if (ts.isPropertyAccessExpression(arg)) return arg.name.text
  return arg.getText(sf).trim()
}

function isDbPropertyAccess(expr: ts.Expression): boolean {
  if (ts.isPropertyAccessExpression(expr)) {
    return expr.name.text === 'db'
  }
  if (ts.isNonNullExpression(expr)) {
    return isDbPropertyAccess(expr.expression)
  }
  return false
}

function rawSqlReceiverName(expr: ts.Expression): string | null {
  let e = expr
  while (ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e)) e = e.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

/** Literal SQL text of a `prepare`/`exec` argument (template substitutions blanked), or null when dynamic. */
function literalSqlText(arg: ts.Expression): string | null {
  if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) return arg.text
  if (ts.isTemplateExpression(arg)) return arg.head.text + arg.templateSpans.map(span => ` ? ${span.literal.text}`).join('')
  return null
}

/** True when any `;`-separated statement of `sql` (comments stripped) is a write/DDL statement. */
export function isSqlWriteStatement(sql: string): boolean {
  const stripped = sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ')
  return stripped
    .split(';')
    .map(stmt => stmt.trim())
    .some(stmt => SQL_WRITE_STATEMENT_RE.test(stmt) || SQL_CTE_WRITE_RE.test(stmt))
}

function formatCountRegression(label: string, v: AliasedCountViolation): string {
  const where = v.group.length === 1
    ? v.group[0]!
    : `ledger group [${v.group.join(', ')}] (${Object.entries(v.files).map(([f, n]) => `${f}=${n}`).join(', ')})`
  return `${label} count regression in ${where}: got ${v.actual}, baseline max ${v.allowed}`
}

export function scanDirectDbWrites(rootDir: string, options: DirectDbWriteScanOptions = {}): DirectDbWriteAuditResult {
  const ledger = options.moveLedger ?? loadRepoMoveLedger(rootDir)
  const drizzleBaseline = options.drizzleBaseline ?? BASELINE_DIRECT_DB_WRITES
  const rawSqlWriteBaseline = options.rawSqlWriteBaseline ?? BASELINE_RAW_SQL_WRITES
  const dynamicSqlBaseline = options.dynamicSqlBaseline ?? BASELINE_DYNAMIC_SQL_CALLS
  const files = collectServerTsFiles(rootDir)
  const findingsWriteHits: DirectDbWriteHit[] = []
  const directDbWriteHits: DirectDbWriteHit[] = []
  const countsByFile: Record<string, number> = {}
  const rawSqlWriteHits: DirectDbWriteHit[] = []
  const rawSqlWriteCountsByFile: Record<string, number> = {}
  const dynamicSqlHits: DirectDbWriteHit[] = []
  const dynamicSqlCountsByFile: Record<string, number> = {}

  for (const rel of files) {
    if (aliasMatches(rel, ledger, p => STORE_OWNED_FILE_RE.test(p))) continue
    const abs = join(rootDir, rel)
    if (!statSync(abs).isFile()) continue
    const sourceText = readFileSync(abs, 'utf8')
    const sf = ts.createSourceFile(abs, sourceText, ts.ScriptTarget.Latest, true)

    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const methodName = node.expression.name.text
        const receiver = node.expression.expression

        // 1. Drizzle `.db.(insert|update|delete)(table)`
        if ((methodName === 'insert' || methodName === 'update' || methodName === 'delete') && isDbPropertyAccess(receiver)) {
          const target = extractTargetTableName(node.arguments[0], sf)
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          if (target === 'findings') {
            findingsWriteHits.push({
              file: rel,
              line,
              kind: 'drizzle_findings_write',
              method: `db.${methodName}`,
              target,
            })
          } else {
            directDbWriteHits.push({
              file: rel,
              line,
              kind: 'drizzle_direct_write',
              method: `db.${methodName}`,
              target,
            })
            countsByFile[rel] = (countsByFile[rel] ?? 0) + 1
          }
        }

        // 2. Raw SQL `.prepare(...)` / `.exec(...)` targeting `findings`
        if (methodName === 'prepare' || methodName === 'exec') {
          const firstArg = node.arguments[0]
          let isFindingsWrite = false
          if (firstArg && (ts.isStringLiteral(firstArg) || ts.isNoSubstitutionTemplateLiteral(firstArg) || ts.isTemplateExpression(firstArg))) {
            const sqlText = firstArg.getText(sf)
            if (RAW_SQL_FINDINGS_WRITE_RE.test(sqlText)) {
              isFindingsWrite = true
              const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
              findingsWriteHits.push({
                file: rel,
                line,
                kind: 'raw_sql_findings_write',
                method: methodName,
                target: 'findings',
              })
            }
          }

          // 3. Raw SQL write / dynamic-SQL calls on a raw SQLite handle (`client` / `db`).
          const receiverName = rawSqlReceiverName(receiver)
          if (!isFindingsWrite && firstArg && receiverName && RAW_SQL_RECEIVER_NAMES.has(receiverName)) {
            const sql = literalSqlText(firstArg)
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
            const method = `${receiverName}.${methodName}`
            if (sql === null) {
              dynamicSqlHits.push({ file: rel, line, kind: 'raw_sql_dynamic', method, target: '<dynamic>' })
              dynamicSqlCountsByFile[rel] = (dynamicSqlCountsByFile[rel] ?? 0) + 1
            } else if (isSqlWriteStatement(sql)) {
              const target = sql.trim().split(/\s+/).slice(0, 2).join(' ').toUpperCase().slice(0, 40)
              rawSqlWriteHits.push({ file: rel, line, kind: 'raw_sql_write', method, target })
              rawSqlWriteCountsByFile[rel] = (rawSqlWriteCountsByFile[rel] ?? 0) + 1
            }
          }
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }

  const regressions: string[] = []
  for (const hit of findingsWriteHits) {
    regressions.push(
      `Direct findings-table write forbidden outside store-*.ts: ${hit.file}:${hit.line} (${hit.method}(${hit.target}))`,
    )
  }

  for (const v of evaluateAliasedCountBaseline(countsByFile, drizzleBaseline, ledger)) {
    regressions.push(formatCountRegression('Direct .db write', v))
  }
  for (const v of evaluateAliasedCountBaseline(rawSqlWriteCountsByFile, rawSqlWriteBaseline, ledger)) {
    regressions.push(`${formatCountRegression('Raw SQL write (client/db.prepare|exec)', v)} — route writes through store-*.ts`)
  }
  for (const v of evaluateAliasedCountBaseline(dynamicSqlCountsByFile, dynamicSqlBaseline, ledger)) {
    regressions.push(`${formatCountRegression('Dynamic (non-literal) raw SQL', v)} — use literal SQL or a store-*.ts method`)
  }

  const sum = (rec: Readonly<Record<string, number>>) => Object.values(rec).reduce((acc, n) => acc + n, 0)
  return {
    ok: regressions.length === 0,
    rootDir,
    filesScanned: files.length,
    findingsWriteHits,
    directDbWriteHits,
    countsByFile,
    rawSqlWriteHits,
    rawSqlWriteCountsByFile,
    dynamicSqlHits,
    dynamicSqlCountsByFile,
    regressions,
    totalDirectWrites: directDbWriteHits.length,
    baselineTotal: sum(drizzleBaseline),
    totalRawSqlWrites: rawSqlWriteHits.length,
    rawSqlWriteBaselineTotal: sum(rawSqlWriteBaseline),
    totalDynamicSqlCalls: dynamicSqlHits.length,
    dynamicSqlBaselineTotal: sum(dynamicSqlBaseline),
  }
}

export function main(): void {
  const args = process.argv.slice(2)
  const jsonMode = args.includes('--json')
  const rootDir = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let result: DirectDbWriteAuditResult
  try {
    result = scanDirectDbWrites(rootDir)
  } catch (err) {
    process.stderr.write(`FAIL: direct DB writes ratchet — ${(err as Error).message}\n`)
    process.exit(1)
  }
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
  } else if (result.ok) {
    process.stdout.write(
      `PASS: direct DB writes ratchet (${result.findingsWriteHits.length} direct findings writes, `
      + `${result.totalDirectWrites}/${result.baselineTotal} legacy non-findings .db writes, `
      + `${result.totalRawSqlWrites}/${result.rawSqlWriteBaselineTotal} raw SQL writes, `
      + `${result.totalDynamicSqlCalls}/${result.dynamicSqlBaselineTotal} dynamic SQL calls across `
      + `${result.filesScanned} server files)\n`,
    )
  } else {
    process.stderr.write(`FAIL: direct DB writes ratchet (${result.regressions.length} violation(s)):\n`)
    for (const r of result.regressions) {
      process.stderr.write(`  - ${r}\n`)
    }
  }
  process.exit(result.ok ? 0 : 1)
}

const isEntrypoint = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isEntrypoint) {
  main()
}
