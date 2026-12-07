#!/usr/bin/env node
/**
 * Canonical `kovo.ground-truth/v2` JSONL funnel-ledger (coverage-loop ground-truth harness).
 *
 * One record per verified (or refuted) vulnerability in a corpus repo, keyed by the shared
 * `fingerprintOf` (`scripts/lib/fingerprint-ledger.mjs`). Every record MUST carry the 2x cold-boot
 * `--internal` patch-differential receipt: the benign canary check passes on the vulnerable build on
 * BOTH boots (`vulnPass`) and fails on the patched build on BOTH boots (`patchedFail`). Static-only
 * entries (no receipt, or `evidence: 'static'`) are rejected: zero static-only mirages.
 *
 *   status                      receipt requirement
 *   kernel_confirmed            vulnPass [true, true] + patchedFail [true, true]
 *   lab_confirmed_kernel_gap    vulnPass [true, true] + patchedFail [true, true] (kernel missed it)
 *   refuted                     both boots ran, but the differential did NOT hold
 *
 *   node scripts/lib/ground-truth-schema.mjs --validate <ledger.jsonl>
 *   node scripts/lib/ground-truth-schema.mjs --ledger <ledger.jsonl> --record <json>
 * Exit: 0 ok | 1 invalid record / bad input | 2 unreadable ledger.
 */
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { atomicWriteFile, fail, fingerprintOf, isObj } from './fingerprint-ledger.mjs'
import { normalizeSlug, repoLabelKeys } from './oss-corpus-manifest.mjs'

const GROUND_TRUTH_SCHEMA = 'kovo.ground-truth/v2'
const STATUSES = Object.freeze(['kernel_confirmed', 'lab_confirmed_kernel_gap', 'refuted'])
const CONFIRMED_STATUSES = new Set(['kernel_confirmed', 'lab_confirmed_kernel_gap'])
const COLD_BOOTS = 2
const CODE_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/

const isBoolPair = v =>
  Array.isArray(v) && v.length === COLD_BOOTS && v.every(b => typeof b === 'boolean')
const allTrue = v => v.every(Boolean)

/** Returns `{ ok, errors }`; error strings are fixed codes (never echo record content). */
export function validateGroundTruthRecord(rec) {
  const errors = []
  if (!isObj(rec)) return { ok: false, errors: ['not_an_object'] }
  if (rec.schema !== GROUND_TRUTH_SCHEMA) errors.push('schema_mismatch')
  try {
    fingerprintOf(rec, 'ground-truth')
  } catch (err) {
    if (err.exitCode === undefined) throw err
    errors.push('missing_fingerprint')
  }
  try {
    normalizeSlug(rec.repo)
  } catch (err) {
    if (err.exitCode === undefined) throw err
    errors.push('invalid_repo')
  }
  if (typeof rec.vulnClass !== 'string' || !CODE_RE.test(rec.vulnClass))
    errors.push('invalid_vuln_class')
  if (!STATUSES.includes(rec.status)) errors.push('invalid_status')
  if (rec.evidence === 'static') errors.push('static_only_rejected')
  const r = rec.receipts
  if (!isObj(r)) {
    errors.push('missing_patch_differential_receipts')
    return { ok: false, errors }
  }
  if (r.mode !== 'internal') errors.push('receipt_not_internal_mode')
  if (r.coldBoots !== COLD_BOOTS) errors.push('receipt_needs_two_cold_boots')
  if (!isBoolPair(r.vulnPass)) errors.push('invalid_vuln_pass_pair')
  if (!isBoolPair(r.patchedFail)) errors.push('invalid_patched_fail_pair')
  if (isBoolPair(r.vulnPass) && isBoolPair(r.patchedFail)) {
    const holds = allTrue(r.vulnPass) && allTrue(r.patchedFail)
    if (CONFIRMED_STATUSES.has(rec.status) && !holds) errors.push('differential_does_not_hold')
    if (rec.status === 'refuted' && holds) errors.push('refuted_but_differential_holds')
  }
  return { ok: errors.length === 0, errors }
}

/** JSONL -> `{ records, rejected: [{ line, errors }] }`; blank lines are skipped. */
function parseGroundTruthJsonl(text) {
  const records = []
  const rejected = []
  text.split('\n').forEach((raw, i) => {
    if (!raw.trim()) return
    let rec
    try {
      rec = JSON.parse(raw)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
      rejected.push({ line: i + 1, errors: ['invalid_json'] })
      return
    }
    const v = validateGroundTruthRecord(rec)
    if (v.ok) records.push(rec)
    else rejected.push({ line: i + 1, errors: v.errors })
  })
  return { records, rejected }
}

export function loadGroundTruthLedger(path) {
  if (!existsSync(path)) throw fail('ground-truth ledger not found', 2)
  return parseGroundTruthJsonl(readFileSync(path, 'utf8'))
}

/** Validated upsert by fingerprint; an invalid ledger is never rewritten (fail-closed). */
export function upsertGroundTruthRecord(path, rec) {
  const v = validateGroundTruthRecord(rec)
  if (!v.ok) throw fail(`invalid ground-truth record: ${v.errors.join(',')}`)
  const ledger = existsSync(path) ? loadGroundTruthLedger(path) : { records: [], rejected: [] }
  if (ledger.rejected.length)
    throw fail('ground-truth ledger has invalid lines; fix before writing', 2)
  const id = fingerprintOf(rec, 'ground-truth')
  const kept = ledger.records.filter(r => fingerprintOf(r, 'ground-truth') !== id)
  const records = [...kept, { ...rec, repo: normalizeSlug(rec.repo) }]
  atomicWriteFile(path, records.map(r => `${JSON.stringify(r)}\n`).join(''))
  return {
    action: 'RECORDED_GROUND_TRUTH',
    fingerprint: id,
    created: kept.length === ledger.records.length,
  }
}

/**
 * Exact join: run label -> confirmed ground-truth count (`kernel_confirmed` + `lab_confirmed_kernel_gap`).
 * Keys are the full slug and its repo-name segment; a label shared by two repos is dropped (ambiguous).
 */
export function groundTruthCeilingsByLabel(records) {
  const bySlug = new Map()
  for (const r of records) {
    const slug = normalizeSlug(r.repo)
    bySlug.set(slug, (bySlug.get(slug) ?? 0) + (CONFIRMED_STATUSES.has(r.status) ? 1 : 0))
  }
  const slugsByKey = new Map()
  for (const slug of bySlug.keys()) {
    for (const key of repoLabelKeys(slug))
      slugsByKey.set(key, [...(slugsByKey.get(key) ?? []), slug])
  }
  const out = new Map()
  for (const [key, slugs] of slugsByKey) if (slugs.length === 1) out.set(key, bySlug.get(slugs[0]))
  return out
}

export function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({
      args: argv,
      options: {
        validate: { type: 'string' },
        ledger: { type: 'string' },
        record: { type: 'string' },
      },
      strict: true,
    })
    let result
    if (values.validate !== undefined) {
      const { records, rejected } = loadGroundTruthLedger(resolve(values.validate))
      result = { schema: GROUND_TRUTH_SCHEMA, valid: records.length, rejected }
      out(`${JSON.stringify(result)}\n`)
      return rejected.length ? 1 : 0
    }
    if (values.record === undefined || values.ledger === undefined)
      throw fail('pass --validate <jsonl> or --ledger <jsonl> --record <json>')
    let rec
    try {
      rec = JSON.parse(values.record)
    } catch (err) {
      throw fail(`--record: invalid JSON (${err.message})`)
    }
    result = upsertGroundTruthRecord(resolve(values.ledger), rec)
    out(`${JSON.stringify(result)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`ground-truth-schema: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
