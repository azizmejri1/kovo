#!/usr/bin/env node
/**
 * Coverage-gap oracle: offline paired read-only codebase gap-analysis + ground-truth promotion gate.
 *
 * 1. Paired audit: the same defensive QA prompt goes to two independent read-only research workers
 *    (Fable 5.2 + Opus 5.5) via `scripts/kovo-dispatch.mjs --mode research --target-mirror <dir>`
 *    over a pinned OSS mirror. Each worker answers with a JSON array of candidate weaknesses
 *    `{ vulnClass, sinkFamily, file, line, symbol, routeShape, expectedCvssMin, controlHypothesis }`.
 * 2. Triangulation: candidates are schema-checked (invalid ones dropped with fixed reason codes),
 *    deduplicated by the shared ledger fingerprint (`file:symbol:class`), and tagged `paired` when
 *    both models independently reported them, `single` otherwise.
 * 3. Promotion gate (fail-closed): a candidate becomes a `kovo.ground-truth/v2` record only with a
 *    2x cold-boot `--internal` patch-differential receipt: the benign canary check passes on the
 *    vulnerable build on BOTH boots, fails on the patched build on BOTH boots, and (when a clean twin
 *    was booted) never passes on the clean twin (strict 0 FP). Static-only candidates never promote.
 *
 * Nothing here executes target code; candidate text never enters Kovo source (R4).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { TAXONOMY_OUTPUT_CONTRACT } from './audit-prompt-builder.mjs'
import { canonicalizeSinkFamily, canonicalizeVulnClass } from './coverage-gap-types.mjs'
import { fail, fingerprintOf, isObj } from './fingerprint-ledger.mjs'
import { upsertGroundTruthRecord, validateGroundTruthRecord } from './ground-truth-schema.mjs'

export const GROUND_TRUTH_SCHEMA = 'kovo.ground-truth/v2'
export const COVERAGE_GAP_REPORT_SCHEMA = 'kovo.coverage-gap-report/v1'
/** Paired auditors: `kovo-dispatch --model` alias -> pinned model id. */
export const AUDIT_MODELS = Object.freeze({ fable: 'claude-fable-5-2', opus: 'claude-opus-5-5' })
const COLD_BOOTS = 2
const CODE_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/
const SYMBOL_RE = /^[A-Za-z_$][A-Za-z0-9_$.#:<>-]{0,127}$/
const ROUTE_SHAPE_RE = /^(?:[A-Z]{3,7} )?\/[A-Za-z0-9_.~:{}*/-]{0,199}$/
const FILE_MAX_CHARS = 300
const HYPOTHESIS_MAX_CHARS = 400

const SCRIPTS_DIR = resolve(fileURLToPath(import.meta.url), '..', '..')
const DISPATCH_SCRIPT = join(SCRIPTS_DIR, 'kovo-dispatch.mjs')

const CANDIDATE_TASK = [
  'Perform a read-only defensive code review of the repository mirror in your working directory.',
  'List server-side weaknesses a verification scanner should be able to confirm with a benign canary',
  'check (authorization gaps, injection sinks, unsafe deserialization, path handling, SSRF, etc.).',
  'Never write exploit payloads, attack steps, or concrete test strings; describe the sink and the',
  'missing control only. Answer with ONE fenced JSON array; each item has exactly these keys:',
  '{"vulnClass": snake_case code, "sinkFamily": snake_case code, "file": repo-relative path,',
  '"line": positive integer, "symbol": enclosing function or handler name,',
  '"routeShape": "METHOD /path/{param}" template or null, "expectedCvssMin": number 0-10,',
  '"controlHypothesis": one sentence naming the missing or bypassable control}.',
  ...TAXONOMY_OUTPUT_CONTRACT,
]

/** Candidate-audit prompt; `frame` = `{ system, cohort }` from the firewall-checked prompt builder. */
export function buildCandidateAuditPrompt(frame) {
  if (!isObj(frame) || typeof frame.system !== 'string' || typeof frame.cohort !== 'string')
    throw fail('candidate audit needs a firewall-checked prompt frame')
  return [frame.system, '', `Corpus cohort: ${frame.cohort}`, '', ...CANDIDATE_TASK].join('\n')
}

const isRelPath = f =>
  typeof f === 'string' &&
  f.length > 0 &&
  f.length <= FILE_MAX_CHARS &&
  !f.startsWith('/') &&
  !/^[A-Za-z]:/.test(f) &&
  !f.split(/[\\/]/).includes('..') &&
  !/[\s\0]/.test(f)

/** Returns `{ ok, candidate?, errors }`; error strings are fixed codes (never echo content). */
export function validateCandidate(raw) {
  if (!isObj(raw)) return { ok: false, errors: ['not_an_object'] }
  const errors = []
  // Canonical taxonomy keys: model synonyms (`server_side_request_forgery`) collapse to one code.
  const vulnClass = canonicalizeVulnClass(raw.vulnClass)
  const sinkFamily = canonicalizeSinkFamily(raw.sinkFamily)
  const file = typeof raw.file === 'string' ? raw.file.trim().replace(/^\.\//, '') : ''
  const symbol = typeof raw.symbol === 'string' ? raw.symbol.trim() : ''
  const route = raw.routeShape
  const routeShape = typeof route === 'string' && route.trim() ? route.trim() : null
  const hypothesis = typeof raw.controlHypothesis === 'string' ? raw.controlHypothesis.trim() : ''
  if (!CODE_RE.test(vulnClass)) errors.push('invalid_vuln_class')
  if (!CODE_RE.test(sinkFamily)) errors.push('invalid_sink_family')
  if (!isRelPath(file)) errors.push('invalid_file')
  if (!Number.isInteger(raw.line) || raw.line < 1) errors.push('invalid_line')
  if (!SYMBOL_RE.test(symbol)) errors.push('invalid_symbol')
  if (routeShape !== null && !ROUTE_SHAPE_RE.test(routeShape)) errors.push('invalid_route_shape')
  const cvss = raw.expectedCvssMin
  if (typeof cvss !== 'number' || !(cvss >= 0 && cvss <= 10)) errors.push('invalid_cvss_min')
  if (!hypothesis || hypothesis.length > HYPOTHESIS_MAX_CHARS) errors.push('invalid_hypothesis')
  if (errors.length) return { ok: false, errors }
  const candidate = { vulnClass, sinkFamily, file, line: raw.line, symbol, routeShape }
  return {
    ok: true,
    candidate: { ...candidate, expectedCvssMin: cvss, controlHypothesis: hypothesis },
    errors,
  }
}

/** Shared ledger fingerprint (`file:symbol:class`) so promoted records join the same key space. */
export const candidateKey = c =>
  fingerprintOf({ file: c.file, symbol: c.symbol, class: c.vulnClass })

/** Last fenced ```json block, else the outermost `[...]` span; `null` when nothing parses. */
function extractJsonArray(raw) {
  const text = String(raw)
  const fenced = [...text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)].map(m => m[1])
  const start = text.indexOf('[')
  const end = text.lastIndexOf(']')
  const spans = [
    ...fenced.reverse(),
    ...(start !== -1 && end > start ? [text.slice(start, end + 1)] : []),
  ]
  for (const span of spans) {
    try {
      const v = JSON.parse(span)
      if (Array.isArray(v)) return v
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
    }
  }
  return null
}

/** Worker result text -> `{ candidates, rejected: { code: count }, parsed }` (fail-closed). */
export function parseAuditCandidates(text) {
  const arr = extractJsonArray(text ?? '')
  if (!arr) return { candidates: [], rejected: { unparseable_output: 1 }, parsed: false }
  const candidates = []
  const rejected = {}
  for (const raw of arr) {
    const v = validateCandidate(raw)
    if (v.ok) candidates.push(v.candidate)
    else for (const e of v.errors) rejected[e] = (rejected[e] ?? 0) + 1
  }
  return { candidates, rejected, parsed: true }
}

/**
 * Dedup + triangulate per-model candidate lists (`{ fable: [...], opus: [...] }`) on canonical
 * `vulnClass` / `sinkFamily` codes (synonyms from either model share one key). Same key ->
 * one merged candidate: lowest line, conservative (lowest) CVSS floor, first non-null route shape.
 * Output order: paired before single, then by key (deterministic).
 */
export function triangulateCandidates(byModel) {
  const merged = new Map()
  for (const source of Object.keys(AUDIT_MODELS)) {
    for (const raw of byModel?.[source] ?? []) {
      const c = {
        ...raw,
        vulnClass: canonicalizeVulnClass(raw.vulnClass),
        sinkFamily: canonicalizeSinkFamily(raw.sinkFamily),
      }
      const key = candidateKey(c)
      const prev = merged.get(key)
      if (!prev) {
        merged.set(key, { ...c, key, sources: [source] })
        continue
      }
      if (!prev.sources.includes(source)) prev.sources.push(source)
      prev.line = Math.min(prev.line, c.line)
      prev.expectedCvssMin = Math.min(prev.expectedCvssMin, c.expectedCvssMin)
      prev.routeShape ??= c.routeShape
    }
  }
  const out = [...merged.values()].map(c => ({
    ...c,
    agreement: c.sources.length === Object.keys(AUDIT_MODELS).length ? 'paired' : 'single',
  }))
  const rank = c => (c.agreement === 'paired' ? 0 : 1)
  return out.sort((a, b) => rank(a) - rank(b) || a.key.localeCompare(b.key))
}

const isBoolPair = v =>
  Array.isArray(v) && v.length === COLD_BOOTS && v.every(b => typeof b === 'boolean')

/**
 * 2x cold-boot + patch-diff contract for one candidate. `receipt` =
 * `{ mode: 'internal', coldBoots: 2, vulnPass: [b, b], patchedFail: [b, b], cleanTwinPass?: [b, b],
 *    kernelConfirmed?: boolean }`. Returns `{ ok, status, errors, record? }`; ok only when every boot
 * holds AND the resulting `kovo.ground-truth/v2` record validates.
 */
export function validateGroundTruthCandidate({ repo, candidate, receipt }) {
  const errors = []
  if (!isObj(candidate) || !validateCandidate(candidate).ok) errors.push('invalid_candidate')
  if (!isObj(receipt))
    return { ok: false, status: 'unverified', errors: [...errors, 'missing_receipt'] }
  if (receipt.evidence === 'static') errors.push('static_only_rejected')
  if (receipt.mode !== 'internal') errors.push('receipt_not_internal_mode')
  if (receipt.coldBoots !== COLD_BOOTS) errors.push('receipt_needs_two_cold_boots')
  if (!isBoolPair(receipt.vulnPass)) errors.push('invalid_vuln_pass_pair')
  else if (!receipt.vulnPass[0]) errors.push('cold_boot_1_vuln_not_confirmed')
  else if (!receipt.vulnPass[1]) errors.push('cold_boot_2_vuln_not_confirmed')
  if (!isBoolPair(receipt.patchedFail)) errors.push('invalid_patched_fail_pair')
  else if (!receipt.patchedFail.every(Boolean)) errors.push('patched_build_false_positive')
  const twin = receipt.cleanTwinPass
  if (twin !== undefined && !isBoolPair(twin)) errors.push('invalid_clean_twin_pair')
  else if (twin?.some(Boolean)) errors.push('clean_twin_false_positive')
  if (errors.length) return { ok: false, status: 'rejected', errors }
  const c = validateCandidate(candidate).candidate
  const status = receipt.kernelConfirmed === true ? 'kernel_confirmed' : 'lab_confirmed_kernel_gap'
  const receipts = {
    mode: 'internal',
    coldBoots: COLD_BOOTS,
    vulnPass: [...receipt.vulnPass],
    patchedFail: [...receipt.patchedFail],
    ...(twin ? { cleanTwinPass: [...twin] } : {}),
  }
  const record = {
    schema: GROUND_TRUTH_SCHEMA,
    repo,
    class: c.vulnClass,
    ...c,
    sources: Array.isArray(candidate.sources) ? [...candidate.sources] : [],
    evidence: 'patch_differential',
    status,
    receipts,
  }
  const v = validateGroundTruthRecord(record)
  if (!v.ok) return { ok: false, status: 'rejected', errors: v.errors }
  return { ok: true, status, errors: [], record }
}

/**
 * Gate every triangulated candidate against its receipt (`receiptsByKey[candidate.key]`); only
 * passing ones are upserted into the ground-truth ledger (`ledgerPath`; omit for a dry check).
 */
export function promoteCandidates({ repo, candidates, receiptsByKey = {}, ledgerPath = null }) {
  const promoted = []
  const rejected = []
  const unverified = []
  for (const candidate of candidates) {
    const receipt = receiptsByKey[candidate.key]
    if (receipt === undefined) {
      unverified.push(candidate.key)
      continue
    }
    const v = validateGroundTruthCandidate({ repo, candidate, receipt })
    if (!v.ok) {
      rejected.push({ key: candidate.key, errors: v.errors })
      continue
    }
    const write = ledgerPath ? upsertGroundTruthRecord(ledgerPath, v.record) : null
    promoted.push({
      key: candidate.key,
      status: v.status,
      fingerprint: write?.fingerprint ?? candidate.key,
    })
  }
  return { promoted, rejected, unverified }
}

/** `kovo-dispatch` argv for one read-only research worker over the mirror. */
export function buildDispatchArgv({ model, stream, promptFile, mirror, out }) {
  if (!AUDIT_MODELS[model])
    throw fail(`unknown audit model (use ${Object.keys(AUDIT_MODELS).join('|')})`)
  return [
    DISPATCH_SCRIPT,
    ...['--stream', stream, '--prompt-file', promptFile, '--model', model],
    ...['--mode', 'research', '--target-mirror', mirror, '--out', out],
  ]
}

function defaultRunDispatch(argv) {
  const r = spawnSync(process.execPath, argv, { stdio: ['ignore', 'inherit', 'inherit'] })
  if (r.error) throw fail(`kovo-dispatch spawn failed: ${r.error.code ?? 'error'}`, 2)
  return { status: r.status }
}

/**
 * Run both auditors (sequential; each is its own pool job) and parse their outputs. `runDispatch`
 * is injectable for hermetic tests; a non-zero exit or missing output fails closed for that model.
 */
export function runPairedAudit({
  streamPrefix,
  promptFile,
  mirror,
  workDir,
  runDispatch = defaultRunDispatch,
}) {
  const byModel = {}
  const perModel = {}
  for (const model of Object.keys(AUDIT_MODELS)) {
    const out = join(workDir, `${model}-candidates.txt`)
    const argv = buildDispatchArgv({
      model,
      stream: `${streamPrefix}-${model}`,
      promptFile,
      mirror,
      out,
    })
    const { status } = runDispatch(argv)
    const text = status === 0 && existsSync(out) ? readFileSync(out, 'utf8') : null
    const parsed =
      text === null
        ? { candidates: [], rejected: { dispatch_failed: 1 } }
        : parseAuditCandidates(text)
    byModel[model] = parsed.candidates
    perModel[model] = {
      model: AUDIT_MODELS[model],
      exit: status,
      accepted: parsed.candidates.length,
      rejected: parsed.rejected,
    }
  }
  return { byModel, perModel, candidates: triangulateCandidates(byModel) }
}
