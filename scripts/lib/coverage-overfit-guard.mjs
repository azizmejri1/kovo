/**
 * Coverage-loop 4-layer anti-overfit guard: every proposed engine fix for a `kovo.coverage-cluster/v1`
 * cluster must clear ALL four layers (fail-closed: malformed / missing evidence fails the layer) before
 * promotion.
 *
 *   L1 cross-app generality  the cluster spans >= 2 distinct dev (`train`-cohort) repos and no held-out repo.
 *   L2 zero leakage          the proposed diff adds no corpus repo slug token (R4), no URL / route path literal
 *                            in product code (R4), and no English keyword-list regex or word list (R2, the
 *                            locked `scripts/check-no-semantic-regex.ts` lexicon).
 *   L3 held-out lift         before/after standalone Flash scorecards over the salted held-out split
 *                            (`oss-corpus-manifest.mjs` cohorts): `devLift > 0`, `heldOutDelta >= 0`, and no
 *                            held-out target regresses.
 *   L4 clean-twin FP         every clean-twin target reports `confirmed === 0` (unknown counts fail).
 *
 * `planQuotaPacedWork` paces offline Claude-driven coverage-loop jobs (code audits, fix authoring) through
 * the shared quota gate (`pool-disk-quota.mjs`): they pause on `r305_only`; standalone Flash scans are
 * never gated. Output is secret-free: violations carry rule codes, file paths, line numbers, and manifest
 * tokens only — never diff text or route literals.
 */
import {
  MIN_REGEX_STEMS,
  MIN_WORDLIST_STEMS,
  MIN_WORDLIST_STRINGS,
} from '../check-no-semantic-regex.ts'
import { regexSemanticStems, semanticStems } from '../check-no-semantic-regex.ts'
import { COVERAGE_CLUSTER_SCHEMA } from './coverage-gap-types.mjs'
import { DEFAULT_MIN_APPS } from './coverage-cluster-compiler.mjs'
import { isObj } from './fingerprint-ledger.mjs'
import { cohortForLabel, extractForbiddenTokens, isHeldOut } from './oss-corpus-manifest.mjs'
import { QUOTA_LANES, QUOTA_TIERS, quotaAdmission } from './pool-disk-quota.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'

export const OVERFIT_GUARD_SCHEMA = 'kovo.coverage-overfit-guard/v1'
export const LAYERS = Object.freeze([
  'crossAppGenerality',
  'zeroLeakage',
  'heldOutLift',
  'cleanTwinFp',
])
/** Discovery WORDLIST-REGEX convention: more than 6 bare-word alternatives is a keyword list. */
export const MAX_BARE_WORD_ALTERNATIVES = 6
/** Product-code roots where route literals and R2 regexes / word lists are scanned (slugs: every file). */
export const PRODUCT_ROOTS = Object.freeze(['src/', 'worker/'])
const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/
const BARE_WORD_RE = /^[A-Za-z]{3,}$/
const URL_LITERAL_RE = /^[a-z][a-z0-9+.-]*:\/\/\S/i
const ROUTE_LITERAL_RE = /^\/[A-Za-z0-9_.:{}@~-]+(?:\/[A-Za-z0-9_.:{}@~*-]*)+$/
const REGEX_LITERAL_RE =
  /(?:^|[=(,:!&|?{};[]|\breturn)\s*\/(?![*/])((?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n[])+)\/[dgimsuvy]*/g
const REGEXP_CALL_RE = /\bRegExp\(\s*(['"`])((?:\\.|(?!\1).)*)\1/g
const SPLIT_CALL_RE = /^\s*\.\s*split\s*\(/

const layer = (ok, detail) => ({ ok, ...detail })
const isCount = v => Number.isInteger(v) && v >= 0

/* ---------------- L1: cross-app generality ---------------- */

/** Pick the cluster under review: a bare cluster object, or one `clusterId` from a cluster report. */
export function selectCluster(doc, clusterId = null) {
  if (!isObj(doc)) return null
  if (doc.schema !== COVERAGE_CLUSTER_SCHEMA) return doc
  if (!clusterId) return null
  const all = ['actionableClusters', 'singleAppDiagnostics', 'skippedClusters'].flatMap(k =>
    Array.isArray(doc[k]) ? doc[k] : [],
  )
  return all.find(c => c?.clusterId === clusterId) ?? null
}

export function checkCrossAppGenerality(cluster, manifest, { minApps = DEFAULT_MIN_APPS } = {}) {
  const reasons = []
  if (!isObj(cluster)) return layer(false, { reasons: ['cluster_missing'], devApps: 0 })
  const apps = Array.isArray(cluster.apps) ? [...new Set(cluster.apps.map(String))] : []
  if (!apps.length) reasons.push('cluster_apps_missing')
  if (!isCount(cluster.distinctAppsCount) || cluster.distinctAppsCount !== apps.length)
    reasons.push('distinct_apps_count_mismatch')
  if (cluster.singleAppDiagnostic === true) reasons.push('single_app_diagnostic')
  const cohorts = apps.map(app => cohortForLabel(manifest, app))
  const devApps = cohorts.filter(c => c === 'train').length
  if (cohorts.some(c => isHeldOut(c))) reasons.push('heldout_app_in_cluster')
  if (cohorts.some(c => c === null)) reasons.push('unmanaged_app_in_cluster')
  if (devApps < minApps) reasons.push('below_min_dev_apps')
  return layer(reasons.length === 0, { reasons, devApps, minApps })
}

/* ---------------- L2: zero target-app / word-list leakage ---------------- */

/** Added lines of a unified diff -> `[{ file, line, text }]` (deleted files / binary hunks skipped). */
export function parseAddedLines(diffText) {
  const out = []
  let file = null
  let line = 0
  let prev = ''
  for (const raw of String(diffText ?? '').split('\n')) {
    const header = raw.startsWith('+++ ') && prev.startsWith('--- ')
    prev = raw
    if (header) {
      const p = raw.slice(4).trim()
      file = p === '/dev/null' ? null : p.replace(/^b\//, '')
      continue
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw)
    if (hunk) {
      line = Number(hunk[1])
      continue
    }
    if (!file || raw.startsWith('--- ')) continue
    if (raw.startsWith('+')) out.push({ file, line: line++, text: raw.slice(1) })
    else if (raw.startsWith(' ')) line += 1
  }
  return out
}

/** Identifier-aware words: camelCase, snake, kebab, dotted, and spaced forms all split alike. */
const wordsOf = text =>
  String(text)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)

/** True when consecutive words concatenate to the token's compact form (`Widget-Hub`, `widgetHub`, ...). */
function hasTokenWords(words, token) {
  const compact = wordsOf(token).join('')
  if (!compact) return false
  for (let i = 0; i < words.length; i += 1) {
    let joined = ''
    for (let j = i; j < words.length && joined.length < compact.length; j += 1) {
      joined += words[j]
      if (joined === compact) return true
    }
  }
  return false
}

/**
 * Scan source text for string / template literals, skipping comments and regex literals (blanked first).
 * Returns `[{ value, offset, arrayId }]` where `arrayId` is the innermost enclosing `[...]` (or null).
 */
function scanLiterals(text) {
  const src = text.replace(REGEX_LITERAL_RE, m => m.replace(/\/.*$/s, s => ' '.repeat(s.length)))
  const out = []
  const stack = []
  let nextArray = 0
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i]
    if (ch === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i)
      i = nl < 0 ? src.length : nl
    } else if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2)
      i = end < 0 ? src.length : end + 1
    } else if (ch === '[') stack.push(nextArray++)
    else if (ch === ']') stack.pop()
    else if (ch === "'" || ch === '"' || ch === '`') {
      let j = i + 1
      let value = ''
      while (j < src.length && src[j] !== ch && (ch === '`' || src[j] !== '\n')) {
        if (src[j] === '\\') j += 1
        value += src[j] ?? ''
        j += 1
      }
      out.push({ value, offset: i, end: j + 1, arrayId: stack.at(-1) ?? null })
      i = j
    }
  }
  return { src, literals: out }
}

/** Regex sources added on one line: regex literals and string arguments of `RegExp(...)`. */
function regexSourcesOf(text) {
  const out = []
  for (const m of text.matchAll(REGEX_LITERAL_RE)) out.push(m[1])
  for (const m of text.matchAll(REGEXP_CALL_RE)) out.push(m[2])
  return out
}

/** Max count of bare-word alternatives inside any single alternation of a regex source. */
function bareWordAlternatives(source) {
  let best = 0
  const cleaned = source.replace(/\\[bBsSwWdD]/g, '').replace(/\(\?(?:[:=!]|<[=!])?/g, '(')
  for (const group of cleaned.split(/[()]/)) {
    const words = group.split('|').filter(a => BARE_WORD_RE.test(a))
    if (group.includes('|')) best = Math.max(best, words.length)
  }
  return best
}

/** Contiguous added-line runs per file (multi-line array literals are judged as one unit). */
function addedRuns(added) {
  const runs = []
  for (const a of added) {
    const last = runs.at(-1)
    if (last && last.file === a.file && last.endLine + 1 === a.line) {
      last.lines.push(a)
      last.endLine = a.line
    } else runs.push({ file: a.file, startLine: a.line, endLine: a.line, lines: [a] })
  }
  return runs
}

const lineAt = (run, offset) => {
  let acc = 0
  for (const l of run.lines) {
    acc += l.text.length + 1
    if (offset < acc) return l.line
  }
  return run.endLine
}

const isProductCode = file => CODE_FILE_RE.test(file) && PRODUCT_ROOTS.some(r => file.startsWith(r))

/** R2 hits inside one product-code run: semantic / keyword-list regexes and semantic word lists. */
function wordListHits(run) {
  const hits = []
  for (const l of run.lines) {
    for (const source of regexSourcesOf(l.text)) {
      const stems = regexSemanticStems(source)
      if (stems.length >= MIN_REGEX_STEMS)
        hits.push({ rule: 'semantic_regex', file: run.file, line: l.line, stems })
      else if (bareWordAlternatives(source) > MAX_BARE_WORD_ALTERNATIVES)
        hits.push({ rule: 'keyword_list_regex', file: run.file, line: l.line, stems })
    }
  }
  const { src, literals } = scanLiterals(run.lines.map(l => l.text).join('\n'))
  const arrays = new Map()
  for (const lit of literals) {
    if (lit.arrayId === null) continue
    const group = arrays.get(lit.arrayId) ?? []
    group.push(lit)
    arrays.set(lit.arrayId, group)
  }
  const splitLists = literals
    .filter(lit => SPLIT_CALL_RE.test(src.slice(lit.end)))
    .map(lit => lit.value.split(/[\s,|]+/).map((value, k) => ({ ...lit, value, k })))
  for (const group of [...arrays.values(), ...splitLists]) {
    if (group.length < MIN_WORDLIST_STRINGS) continue
    const stems = semanticStems(group.map(g => g.value).join(' '))
    if (stems.length >= MIN_WORDLIST_STEMS)
      hits.push({
        rule: 'semantic_wordlist',
        file: run.file,
        line: lineAt(run, group[0].offset),
        stems,
      })
  }
  return hits
}

/** R4 route hits inside one product-code run: URL literals and multi-segment route path literals. */
function routeLiteralHits(run, exemplarTemplates) {
  const hits = []
  const { literals } = scanLiterals(run.lines.map(l => l.text).join('\n'))
  for (const lit of literals) {
    const v = lit.value.trim()
    const rule = URL_LITERAL_RE.test(v)
      ? 'url_literal'
      : exemplarTemplates.has(v)
        ? 'cluster_route_literal'
        : ROUTE_LITERAL_RE.test(v)
          ? 'route_literal'
          : null
    if (rule) hits.push({ rule, file: run.file, line: lineAt(run, lit.offset) })
  }
  return hits
}

/** Forbidden target-identity tokens: corpus manifest slugs (R4) + cluster app labels + caller extras. */
export function forbiddenTokensFor(manifest, cluster, extra = []) {
  const tokens = new Set(extractForbiddenTokens(manifest))
  const labels = [...(Array.isArray(cluster?.apps) ? cluster.apps : []), ...extra]
  for (const label of labels)
    for (const part of String(label).toLowerCase().split('/'))
      if (part.length >= 3) tokens.add(part)
  return [...tokens].sort()
}

export function checkZeroLeakage(diffText, { tokens = [], cluster = null } = {}) {
  if (typeof diffText !== 'string') return layer(false, { reasons: ['diff_missing'], hits: [] })
  const added = parseAddedLines(diffText)
  const exemplarTemplates = new Set(
    (Array.isArray(cluster?.exemplars) ? cluster.exemplars : [])
      .map(e => e?.pathTemplate)
      .filter(p => typeof p === 'string' && p.startsWith('/')),
  )
  const hits = []
  for (const a of added) {
    const words = wordsOf(a.text)
    for (const token of tokens)
      if (hasTokenWords(words, token))
        hits.push({ rule: 'app_slug', file: a.file, line: a.line, token })
  }
  for (const run of addedRuns(added)) {
    if (!isProductCode(run.file)) continue
    hits.push(...routeLiteralHits(run, exemplarTemplates), ...wordListHits(run))
  }
  const reasons = [...new Set(hits.map(h => `${h.rule}_leak`))].sort()
  return layer(hits.length === 0, { reasons, hits, addedLines: added.length })
}

/* ---------------- L3 / L4: scorecards ---------------- */

/**
 * Per-target rows of one standalone Flash scorecard (`oss-fleet-split` shape: `perTarget: [{ target, twin,
 * confirmed }]`; a bare array or `targets` also accepted). Rows are classified by corpus cohort.
 */
export function classifyScorecard(card, manifest) {
  const rows = Array.isArray(card) ? card : (card?.perTarget ?? card?.targets)
  if (!Array.isArray(rows)) return null
  return rows.map(r => {
    const target = String(r?.target ?? r?.repo ?? '')
    const cohort = cohortForLabel(manifest, target)
    const split =
      r?.twin === true || cohort === 'clean_twin'
        ? 'clean_twin'
        : cohort === 'train'
          ? 'dev'
          : isHeldOut(cohort)
            ? 'held_out'
            : cohort === 'graduated_eval'
              ? 'graduated'
              : 'unmanaged'
    return { key: `${split}:${target}`, target, split, confirmed: r?.confirmed }
  })
}

const sumOf = rows => rows.reduce((s, r) => s + r.confirmed, 0)

export function checkHeldOutLift(scorecards, manifest) {
  const before = classifyScorecard(scorecards?.before, manifest)
  const after = classifyScorecard(scorecards?.after, manifest)
  if (!before || !after) return layer(false, { reasons: ['scorecards_missing'] })
  const reasons = []
  const rows = [...before, ...after].filter(r => r.split === 'dev' || r.split === 'held_out')
  if (rows.some(r => !isCount(r.confirmed))) reasons.push('confirmed_unknown')
  if ([...before, ...after].some(r => r.split === 'unmanaged')) reasons.push('unmanaged_target')
  const keys = rows => [...new Set(rows.map(r => r.key))].sort().join(',')
  const scored = side =>
    side.filter(r => (r.split === 'dev' || r.split === 'held_out') && isCount(r.confirmed))
  if (
    keys(before.filter(r => r.split !== 'clean_twin')) !==
    keys(after.filter(r => r.split !== 'clean_twin'))
  )
    reasons.push('target_set_mismatch')
  const [b, a] = [scored(before), scored(after)]
  const pick = (side, split) => side.filter(r => r.split === split)
  const heldOutTargets = new Set(pick(a, 'held_out').map(r => r.target)).size
  if (!heldOutTargets) reasons.push('heldout_split_empty')
  if (!pick(a, 'dev').length) reasons.push('dev_split_empty')
  const devLift = sumOf(pick(a, 'dev')) - sumOf(pick(b, 'dev'))
  const heldOutDelta = sumOf(pick(a, 'held_out')) - sumOf(pick(b, 'held_out'))
  const beforeBy = new Map(pick(b, 'held_out').map(r => [r.target, r.confirmed]))
  const regressed = pick(a, 'held_out').filter(
    r => r.confirmed < (beforeBy.get(r.target) ?? 0),
  ).length
  if (!(devLift > 0)) reasons.push('no_dev_lift')
  if (heldOutDelta < 0) reasons.push('heldout_regression')
  else if (regressed > 0) reasons.push('heldout_target_regression')
  return layer(reasons.length === 0, {
    reasons,
    devLift,
    heldOutDelta,
    heldOutTargets,
    regressedHeldOutTargets: regressed,
  })
}

export function checkCleanTwinFp(scorecards, manifest) {
  const after = classifyScorecard(scorecards?.after, manifest)
  if (!after) return layer(false, { reasons: ['scorecards_missing'], cleanTwinFp: null })
  const twins = after.filter(r => r.split === 'clean_twin')
  const reasons = []
  if (!twins.length) reasons.push('clean_twin_missing')
  if (twins.some(r => !isCount(r.confirmed))) reasons.push('clean_twin_unknown')
  const cleanTwinFp = twins.filter(r => isCount(r.confirmed)).reduce((s, r) => s + r.confirmed, 0)
  const cardFp = scorecards?.after?.cleanTwinFp
  if (cleanTwinFp > 0 || (cardFp !== undefined && cardFp !== 0)) reasons.push('clean_twin_fp')
  return layer(reasons.length === 0, { reasons, cleanTwinFp, cleanTwins: twins.length })
}

/* ---------------- 4-layer evaluation ---------------- */

/** Evaluate all four layers; every layer always runs so the report names every failure at once. */
export function evaluateOverfitGuard({
  cluster,
  manifest,
  diffText,
  scorecards,
  extraTokens = [],
}) {
  const tokens = forbiddenTokensFor(manifest, cluster, extraTokens)
  const layers = {
    crossAppGenerality: checkCrossAppGenerality(cluster, manifest),
    zeroLeakage: checkZeroLeakage(diffText, { tokens, cluster }),
    heldOutLift: checkHeldOutLift(scorecards, manifest),
    cleanTwinFp: checkCleanTwinFp(scorecards, manifest),
  }
  const failedLayers = LAYERS.filter(k => !layers[k].ok)
  return {
    schema: OVERFIT_GUARD_SCHEMA,
    clusterId: typeof cluster?.clusterId === 'string' ? cluster.clusterId : null,
    ok: failedLayers.length === 0,
    verdict: failedLayers.length === 0 ? 'PROMOTE' : 'REJECT',
    failedLayers,
    layers,
  }
}

/* ---------------- quota-paced coverage-loop work ---------------- */

/** Coverage-loop jobs default to the `priority` lane: they run on `priority_and_r305`, pause on `r305_only`. */
export const COVERAGE_LOOP_LANE = 'priority'

/**
 * Split coverage-loop candidates (`[{ id, jobKind, lane? }]`) into `admitted` / `paused` under a quota
 * snapshot (`readUsageQuota()` result or `{ tier }`). Non-Claude kinds (standalone `flash-scan`) are never
 * gated; Claude kinds may not borrow the reserved `r305-review` lane; unknown kinds / tiers fail closed.
 */
export function planQuotaPacedWork(candidates, quotaSnapshot) {
  const rawTier = quotaSnapshot?.tier
  const tier = QUOTA_TIERS.includes(rawTier) ? rawTier : 'r305_only'
  const quota = { tier }
  const admitted = []
  const paused = []
  for (const c of Array.isArray(candidates) ? candidates : []) {
    const id = String(c?.id ?? '')
    const jobKind = c?.jobKind
    const lane = c?.lane ?? COVERAGE_LOOP_LANE
    const profile = Object.hasOwn(JOB_PROFILES, jobKind) ? JOB_PROFILES[jobKind] : null
    let reason = null
    if (!profile) reason = 'unknown_job_kind'
    else if (!Object.hasOwn(QUOTA_LANES, lane)) reason = 'unknown_lane'
    else if (profile.requiresClaude && QUOTA_LANES[lane] === 0) reason = 'reserved_lane'
    const verdict = reason ? null : quotaAdmission({ jobKind, lane, quota })
    if (verdict?.ok) admitted.push({ id, jobKind, lane, gated: verdict.gated })
    else
      paused.push({ id, jobKind: profile ? jobKind : null, lane, reason: reason ?? verdict.reason })
  }
  return {
    tier,
    tierSource: rawTier === tier ? 'snapshot' : 'unknown_tier_fail_closed',
    admitted,
    paused,
  }
}
