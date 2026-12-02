/**
 * Shared-process batching + affected-first ordering for `scripts/run-fast-tests.sh` (VELOCITY c).
 *
 * Pure Node ESM, no repo imports: loaded by the runner (named exports) AND by every batched child
 * `node --test` process as a second test reporter (default export), so it must stay dependency-free
 * and cheap to import.
 *
 * Model:
 *   - Every fast test file is classified `isolated` (one hermetic process per file, the historical
 *     behaviour) or `batch` (shares one `node --test --test-isolation=none f1 f2 ...` process with
 *     up to `batchSize` other pure unit files). Classification is conservative: quarantined files,
 *     heavy/UI/sim/perf paths, slow or unknown seed timings, and any file whose source mutates
 *     process-global state (env, cwd, globals, console, process listeners/exit, global mocks,
 *     root-level hooks that would leak into sibling files) stay isolated. The one tolerated env
 *     write is a module-scope constant (`process.env.K = 'v'` at column 0); such files only share
 *     a process with files declaring the identical env profile.
 *   - Batched children run with two reporters: TAP (the canonical per-case stream parsed by
 *     `parseTapOutput`) and this module's JSONL reporter, which records the owning file of every
 *     top-level (nesting 0) result in the same event order. `splitBatchTapByFile` uses that 1:1
 *     correspondence to cut the TAP stream into exact per-file segments, so per-case counts and
 *     quarantine matching are identical to an isolated run. Any mismatch/truncation returns null and
 *     the runner falls back to isolated re-runs of the whole batch.
 */
import { basename, dirname } from 'node:path'

export const DEFAULT_FAST_TEST_BATCH_SIZE = 16
export const MAX_FAST_TEST_BATCH_SIZE = 64
/** Files whose seed timing exceeds this stay process-isolated. */
export const BATCH_SLOW_MS = 2500
/** Soft cap on the summed seed timing of one batch so no shared process becomes a long-tail straggler. */
export const DEFAULT_BATCH_BUDGET_MS = 8000
/** Upper bound on files bumped to the front of the queue by affected-first ordering. */
export const DEFAULT_AFFECTED_MAX = 48

/** Path fragments that always run process-isolated (UI/browser/sim/perf/gate-heavy suites). */
export const ISOLATE_PATH_RE = /(?:e2e|playwright|(?:^|\/)sim\/|perf|ux-|ui-|r3-gate|r3-10|v4-m4|v6-auth)/

/**
 * Static process-global mutation detectors. Any hit keeps the file isolated. Deliberately
 * over-broad: a false positive only costs one extra process; a false negative could leak state into
 * a sibling file (which the batch fallback would still surface and isolate).
 */
export const GLOBAL_MUTATION_PATTERNS = Object.freeze([
  { id: 'process.env-assign', re: /process\.env\s*(?:\.\s*[\w$]+|\[[^\]]+\])\s*(?:[-+*/|&?]{0,3}=(?!=)|\+\+|--)/ },
  { id: 'process.env-replace', re: /process\.env\s*=(?!=)/ },
  { id: 'process.env-delete', re: /delete\s+process\.env/ },
  { id: 'process.env-assign-object', re: /Object\.(?:assign|defineProperty|defineProperties)\(\s*process\.env\b/ },
  { id: 'process.chdir', re: /process\.chdir\s*\(/ },
  { id: 'process.exit', re: /process\.(?:exit|abort|kill|reallyExit)\s*\(|process\.exitCode\b/ },
  {
    id: 'process.listeners',
    re: /process\.(?:on|once|off|addListener|prependListener|prependOnceListener|removeListener|removeAllListeners|setMaxListeners|setUncaughtExceptionCaptureCallback|umask)\s*\(/,
  },
  { id: 'process.property-assign', re: /process\.(?:argv|execArgv|title|emitWarning|stdout\.write|stderr\.write|stdin\.\w+|hrtime|nextTick|cwd)\s*=(?!=)/ },
  { id: 'globalThis-assign', re: /\b(?:globalThis|global)\s*(?:\.\s*[\w$]+|\[[^\]]+\])\s*(?:[-+*/|&?]{0,3}=(?!=)|\+\+|--)/ },
  { id: 'globalThis-delete', re: /delete\s+(?:globalThis|global)\b/ },
  { id: 'global-defineProperty', re: /Object\.(?:assign|defineProperty|defineProperties|setPrototypeOf)\(\s*(?:globalThis|global|process|console|Date|Math|JSON|Reflect)\b/ },
  { id: 'console-assign', re: /\bconsole\s*\.\s*[\w$]+\s*=(?!=)/ },
  { id: 'builtin-static-assign', re: /\b(?:Date|Math|JSON|Promise|Error|Reflect|Intl|Atomics|Buffer|URL|EventEmitter|Symbol)\s*\.\s*[\w$]+\s*=(?!=)/ },
  { id: 'prototype-assign', re: /\b[A-Z][\w$]*\.prototype\.[\w$]+\s*=(?!=)/ },
  { id: 'global-mock', re: /\bmock\s*\.\s*(?:method|module|timers|property|getter|setter)\b/ },
  { id: 'global-dispatcher', re: /\b(?:setGlobalDispatcher|registerHooks|setDefaultResultOrder|setDefaultAutoSelectFamily|setServers)\s*\(|\bmodule\.register\s*\(|\bglobalAgent\s*=(?!=)/ },
  { id: 'test-only', re: /\b(?:test|it|describe|suite)\.only\s*\(|\bonly\s*:\s*true\b/ },
  // High-resolution micro-benchmark assertions are sensitive to the larger shared heap / GC pauses.
  { id: 'timing-sensitive', re: /\bperformance\.now\s*\(|\bprocess\.hrtime\b/ },
  { id: 'test-hook-override', re: /\b[\w$]*(?:ForTests?|ForTesting|_FOR_TESTS?)\b/ },
  // Root-level hooks register on the shared root test and would wrap every sibling file's tests.
  { id: 'root-hook', re: /^(?:(?:test|it|describe|suite|t)\s*\.\s*)?(?:before|after|beforeEach|afterEach)\s*\(/m },
])

/**
 * Module-scope constant env assignments (`process.env.KEY = 'v'` / `??= 'v'` at column 0). They run
 * once at import, before any test, so files sharing the exact same set of them ("env profile") see
 * the same post-import environment in a shared batch as they would in isolation. Files are only ever
 * batched with files of an identical profile; any other env write keeps the file isolated.
 */
const MODULE_ENV_CONST_RE = /^process\.env\.([A-Z0-9_]+)\s*(?:\?\?=|=)\s*(['"])([^'"\n]*)\2\s*;?[ \t]*$/gm

/** Extract the module-scope env profile (`KEY=value`, sorted, unique) and the source without those lines. */
export function extractModuleEnvProfile(source) {
  const text = String(source ?? '')
  const entries = new Set()
  for (const m of text.matchAll(MODULE_ENV_CONST_RE)) entries.add(`${m[1]}=${m[3]}`)
  const values = new Map()
  for (const e of entries) {
    const key = e.slice(0, e.indexOf('='))
    values.set(key, (values.get(key) || 0) + 1)
  }
  // The same key set to two different constants is order-dependent: not a stable profile.
  const conflicting = [...values.values()].some(n => n > 1)
  return {
    envProfile: [...entries].sort().join(','),
    conflicting,
    residual: text.replace(MODULE_ENV_CONST_RE, ''),
  }
}

/** Return the ids of every process-global mutation pattern found in `source`. */
export function scanGlobalMutation(source) {
  const text = String(source ?? '')
  const hits = []
  for (const { id, re } of GLOBAL_MUTATION_PATTERNS) {
    if (re.test(text)) hits.push(id)
  }
  return hits
}

/**
 * Classify one fast test file.
 * @param {{ file: string, source?: string|null, quarantined?: boolean, seedMs?: number|undefined, slowMs?: number }} input
 * @returns {{ mode: 'batch'|'isolated', reason: string, envProfile: string }}
 */
export function classifyFastTestFile({ file, source, quarantined = false, seedMs, slowMs = BATCH_SLOW_MS }) {
  const isolated = reason => ({ mode: 'isolated', reason, envProfile: '' })
  if (quarantined) return isolated('quarantined')
  const pathMatch = ISOLATE_PATH_RE.exec(file)
  if (pathMatch) return isolated(`path:${pathMatch[0]}`)
  if (typeof seedMs !== 'number' || !Number.isFinite(seedMs)) return isolated('no-seed-timing')
  if (seedMs > slowMs) return isolated(`slow:${seedMs}ms`)
  if (source === null || source === undefined) return isolated('unreadable')
  const { envProfile, conflicting, residual } = extractModuleEnvProfile(source)
  if (conflicting) return isolated('global:env-profile-conflict')
  const hits = scanGlobalMutation(residual)
  if (hits.length > 0) return isolated(`global:${hits[0]}`)
  return { mode: 'batch', reason: envProfile ? 'env-profile' : 'pure', envProfile }
}

/** Parse `KOVO_FAST_TEST_BATCH_SIZE` (empty → default, 0/1/off → batching disabled). */
export function resolveBatchSize(raw, fallback = DEFAULT_FAST_TEST_BATCH_SIZE) {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s === '') return fallback
  if (s === 'off' || s === 'false' || s === 'no') return 0
  const n = Number(s)
  if (!Number.isFinite(n) || n < 0) return fallback
  const int = Math.floor(n)
  if (int <= 1) return 0
  return Math.min(int, MAX_FAST_TEST_BATCH_SIZE)
}

function chunkBatchable(files, expectedMs, batchSize, budgetMs) {
  const sorted = [...files].sort((a, b) => expectedMs(b) - expectedMs(a) || a.localeCompare(b))
  // Round-robin heavy files across ceil(n/batchSize) bins, then split any bin over budget, so
  // batches stay balanced instead of one batch holding every heavy file.
  const binCount = Math.max(1, Math.ceil(sorted.length / batchSize))
  const bins = Array.from({ length: binCount }, () => ({ files: [], ms: 0 }))
  for (const f of sorted) {
    let best = bins[0]
    for (const bin of bins) {
      if (bin.files.length >= batchSize) continue
      if (best.files.length >= batchSize || bin.ms < best.ms) best = bin
    }
    best.files.push(f)
    best.ms += expectedMs(f)
  }
  const out = []
  for (const bin of bins) {
    let cur = []
    let ms = 0
    for (const f of bin.files) {
      const fm = expectedMs(f)
      if (cur.length > 0 && ms + fm > budgetMs) {
        out.push(cur)
        cur = []
        ms = 0
      }
      cur.push(f)
      ms += fm
    }
    if (cur.length > 0) out.push(cur)
  }
  return out
}

/**
 * Build the ordered execution queue.
 * @param {{
 *   files: string[],
 *   classOf: (file: string) => { mode: 'batch'|'isolated', envProfile?: string },
 *   expectedMs: (file: string) => number,
 *   batchSize: number,
 *   budgetMs?: number,
 *   affected?: Iterable<string>,
 * }} input
 * @returns {Array<{ kind: 'isolated'|'batch', files: string[], expectedMs: number, affected: boolean, envProfile?: string }>}
 */
export function planFastTestUnits({ files, classOf, expectedMs, batchSize, budgetMs = DEFAULT_BATCH_BUDGET_MS, affected = [] }) {
  const affectedSet = new Set(affected)
  const units = []
  const pushIsolated = (file, isAffected) =>
    units.push({ kind: 'isolated', files: [file], expectedMs: expectedMs(file), affected: isAffected })
  const groups = [
    { affected: true, files: files.filter(f => affectedSet.has(f)) },
    { affected: false, files: files.filter(f => !affectedSet.has(f)) },
  ]
  for (const group of groups) {
    // Batchable files are bucketed by env profile: only identical profiles may share a process.
    const byProfile = new Map()
    for (const f of group.files) {
      const cls = classOf(f) || { mode: 'isolated' }
      if (batchSize >= 2 && cls.mode === 'batch') {
        const key = cls.envProfile || ''
        if (!byProfile.has(key)) byProfile.set(key, [])
        byProfile.get(key).push(f)
      } else {
        pushIsolated(f, group.affected)
      }
    }
    for (const envProfile of [...byProfile.keys()].sort()) {
      for (const chunk of chunkBatchable(byProfile.get(envProfile), expectedMs, Math.max(2, batchSize), budgetMs)) {
        if (chunk.length === 1) {
          pushIsolated(chunk[0], group.affected)
        } else {
          units.push({
            kind: 'batch',
            files: [...chunk].sort(),
            expectedMs: chunk.reduce((n, f) => n + expectedMs(f), 0),
            affected: group.affected,
            envProfile,
          })
        }
      }
    }
  }
  // Affected units first (fail fast), then longest-expected-first (LPT); stable tie-break by path.
  return units.sort(
    (a, b) =>
      Number(b.affected) - Number(a.affected) ||
      b.expectedMs - a.expectedMs ||
      a.files[0].localeCompare(b.files[0]),
  )
}

const GENERIC_SEGMENTS = new Set([
  'src', 'server', 'scripts', 'script', 'tests', 'test', 'lib', 'libs', 'components', 'component', 'routes',
  'app', 'apps', 'worker', 'workers', 'docs', 'plans', 'benchmarks', 'bench', 'index', 'types', 'utils',
  'util', 'main', 'config', 'readme', 'shared', 'common', 'core', 'local-lab', 'fixtures', 'corpus', 'results',
  'package', 'package-lock', 'tsconfig', 'agents', 'skills', 'public', 'static', 'assets', 'styles', 'kovo',
])

function stemOf(path) {
  return basename(path)
    .replace(/\.(?:test|spec)\.[cm]?[jt]sx?$/i, '')
    .replace(/\.[cm]?[jt]sx?$|\.(?:json|md|sh|css|html|ya?ml)$/i, '')
    .toLowerCase()
}

function usefulToken(token) {
  return token.length >= 4 && !GENERIC_SEGMENTS.has(token)
}

/**
 * Map changed repo paths to the fast test files they most likely affect, best match first:
 *   0. the changed path IS a selected test file;
 *   1. a test file basename contains the changed file's stem (e.g. `src/server/foo-bar.ts` → `*foo-bar*.test.ts`);
 *   2. a test file basename contains the changed file's parent directory name.
 * Generic stems/dirs (`index`, `src`, `server`, ...) are ignored; the result is capped at `max`.
 */
export function detectAffectedTestFiles(changedPaths, testFiles, { max = DEFAULT_AFFECTED_MAX } = {}) {
  const testSet = new Set(testFiles)
  const stems = testFiles.map(f => [f, stemOf(f)])
  const ranked = new Map()
  const bump = (file, rank) => {
    const prev = ranked.get(file)
    if (prev === undefined || rank < prev) ranked.set(file, rank)
  }
  for (const raw of changedPaths) {
    const p = String(raw || '').trim().replace(/\\/g, '/').replace(/^\.\//, '')
    if (!p) continue
    if (testSet.has(p)) {
      bump(p, 0)
      continue
    }
    const stem = stemOf(p)
    if (usefulToken(stem)) {
      for (const [f, s] of stems) if (s.includes(stem)) bump(f, 1)
    }
    const dir = basename(dirname(p)).toLowerCase()
    if (dir && dir !== '.' && usefulToken(dir)) {
      for (const [f, s] of stems) if (s.includes(dir)) bump(f, 2)
    }
  }
  return [...ranked.entries()]
    .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))
    .slice(0, Math.max(0, max))
    .map(([f]) => f)
}

/** Parse the JSONL produced by the default-export reporter into ordered top-level events. */
export function parseBatchEventsJsonl(text) {
  const out = []
  for (const line of String(text || '').split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const ev = JSON.parse(line)
      if (ev && typeof ev.file === 'string') {
        out.push({ file: ev.file, ok: ev.ok === true, durationMs: Number(ev.durationMs) || 0 })
      }
    } catch {
      return null
    }
  }
  return out
}

/**
 * Split a batched child's TAP stream into per-file TAP segments using the reporter's ordered
 * top-level events (both reporters observe the same event stream, so the k-th depth-0 TAP result
 * belongs to events[k].file). Returns null on any mismatch or truncated stream (missing final plan),
 * which callers must treat as "re-run the whole batch isolated".
 * @param {string} tapText
 * @param {Array<{ file: string }>} events
 * @returns {Map<string, string>|null}
 */
export function splitBatchTapByFile(tapText, events) {
  if (!Array.isArray(events)) return null
  const lines = String(tapText || '').split(/\r?\n/)
  const ends = []
  let plan = null
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]
    if (/^(?:ok|not ok) \d+(?:\s|$)/.test(line)) {
      let end = i + 1
      if (lines[end] === '  ---') {
        end += 1
        while (end < lines.length && lines[end] !== '  ...') end += 1
        if (end >= lines.length) return null
        end += 1
      }
      ends.push(end)
      i = end - 1
      continue
    }
    const pm = /^1\.\.(\d+)$/.exec(line)
    if (pm) plan = Number(pm[1])
  }
  if (plan === null || plan !== ends.length || ends.length !== events.length) return null
  const segments = new Map()
  let start = 0
  for (let k = 0; k < ends.length; k += 1) {
    const seg = lines.slice(start, ends[k]).join('\n')
    const file = events[k].file
    segments.set(file, segments.has(file) ? `${segments.get(file)}\n${seg}` : seg)
    start = ends[k]
  }
  return segments
}

/**
 * `node --test` reporter (loaded via `--test-reporter=<this file>` in batched children): one JSON
 * line per top-level result with its owning file, in event order.
 */
export default async function* fastTestFileReporter(source) {
  for await (const event of source) {
    if (event.type !== 'test:pass' && event.type !== 'test:fail') continue
    const data = event.data || {}
    if (data.nesting !== 0) continue
    yield `${JSON.stringify({
      file: typeof data.file === 'string' ? data.file : '',
      ok: event.type === 'test:pass',
      durationMs: Number(data.details?.duration_ms) || 0,
    })}\n`
  }
}
