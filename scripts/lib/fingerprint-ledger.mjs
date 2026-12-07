/**
 * Shared fingerprint ledger primitives (one module for `scripts/bug-hunt-gate.mjs` and the
 * `kovo.ground-truth/v2` funnel-ledger in `scripts/lib/ground-truth-schema.mjs`).
 *
 * - `loadLedger` / `saveLedger`: atomic JSON ledger (`{ lastAuditedSha, rotationCursor, runs, findings }`).
 *   A missing ledger is empty; an unparseable one fails fast (exit 2) and is never silently overwritten.
 * - `atomicWriteFile`: temp file in the same dir + `renameSync` (mode 600), shared by both ledgers.
 * - `fingerprintOf`: deterministic finding key (explicit `id`, else `file:symbol:class`).
 * - `recordFinding`: upsert one finding by fingerprint, preserving every other ledger field.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export const OPEN_STATUSES = Object.freeze(['open', 'in_flight'])
export const CLOSED_STATUSES = Object.freeze(['fixed', 'wont_fix'])

/** Expected failures carry an exit code (1 bad input, 2 corrupt state / git failure). */
export const fail = (message, exitCode = 1) => Object.assign(new Error(message), { exitCode })
export const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v)

const EMPTY_LEDGER = '{"lastAuditedSha":null,"rotationCursor":0,"runs":[],"findings":{}}'
const emptyLedger = () => JSON.parse(EMPTY_LEDGER)

/**
 * Missing ledger -> empty; unparseable ledger fails fast (never silently overwritten).
 * `rotationModulo` (lens count) wraps the cursor; when omitted the stored cursor is kept as-is.
 */
export function loadLedger(path, { rotationModulo } = {}) {
  if (!existsSync(path)) return emptyLedger()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw)) throw fail(`corrupt ledger ${path}: top level must be an object`, 2)
  const cursor = raw.rotationCursor
  const valid = Number.isInteger(cursor) && cursor >= 0
  return {
    lastAuditedSha: typeof raw.lastAuditedSha === 'string' ? raw.lastAuditedSha : null,
    rotationCursor: !valid ? 0 : rotationModulo ? cursor % rotationModulo : cursor,
    runs: Array.isArray(raw.runs) ? raw.runs : [],
    findings: isObj(raw.findings) ? raw.findings : {},
  }
}

/** Atomic write: temp file in the same dir + `renameSync`. */
export function atomicWriteFile(path, text) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`
  try {
    writeFileSync(tmp, text, { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

export function saveLedger(path, ledger) {
  atomicWriteFile(path, `${JSON.stringify(ledger, null, 2)}\n`)
}

/** Deterministic key: explicit `id`, else `file:symbol:class`. */
export function fingerprintOf(f, flag = '--record-finding') {
  if (typeof f.id === 'string' && f.id.trim()) return f.id.trim()
  const parts = [f.file, f.symbol, f.class]
  if (parts.every(v => typeof v === 'string' && v.trim())) return parts.join(':')
  throw fail(`${flag}: needs a non-empty \`id\` or \`file\` + \`symbol\` + \`class\``)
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
