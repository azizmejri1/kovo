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
 *     heavy/UI/sim/perf paths, slow seed timings, and any file whose source mutates process-global
 *     state (env, cwd, globals, console, process listeners/exit, global mocks, root-level hooks
 *     that would leak into sibling files) stay isolated. Files with no seed timing yet (new files)
 *     are batched when statically pure: a batch that fails is re-run file-by-file isolated and the
 *     culprit is learned host-side, so a stale seed never needs to cost a process per new file.
 *   - Env writes: per-test overrides go through `withEnv(...)` (`tests/helpers/with-env.ts`), which
 *     restores the exact prior env on dispose/settle. Batched files run strictly sequentially in one
 *     process (`--test-isolation=none` forces concurrency 1), so a scoped, self-restoring override
 *     cannot leak into a sibling file; such files contain no direct `process.env` write and batch as
 *     `pure`. The one tolerated direct env write is a module-scope constant (`process.env.K = 'v'`
 *     at column 0); such files only share a process with files declaring the identical env profile.
 *   - Batched children run with two reporters: TAP (the canonical per-case stream parsed by
 *     `parseTapOutput`) and this module's JSONL reporter, which records the owning file of every
 *     top-level (nesting 0) result in the same event order. `splitBatchTapByFile` uses that 1:1
 *     correspondence to cut the TAP stream into exact per-file segments, so per-case counts and
 *     quarantine matching are identical to an isolated run. Any mismatch/truncation returns null and
 *     the runner falls back to isolated re-runs of the whole batch.
 *   - Explicit opt-in isolation: a `// @isolated[: reason]` line in a file's header (first lines)
 *     always isolates it, with the reason surfaced in the census (`header:@isolated`).
 *   - Case-level quarantine: per-case `tests/QUARANTINE.json` entries no longer isolate the whole
 *     file. A file with quarantined cases is batched when it is otherwise batchable; the runner
 *     accepts a batch whose only failing cases are quarantined ones (per-file TAP attribution makes
 *     the case-level match identical to an isolated run).
 *   - Batch env flags (`BATCH_ENV_FLAGS`, `KOVO_ALLOW_LOCAL_LAB=1`): a file whose ONLY env writes
 *     set a batch flag to its profile value or restore it (`prev = process.env.K; process.env.K =
 *     '1'; ... process.env.K = prev` / `delete process.env.K`) joins the `K=1` env profile. The
 *     runner presets the flag in that batch's process env, so every such write is a no-op for
 *     siblings (they all see `K=1` from process start, exactly like the module-scope profile).
 */
import { basename, dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const DEFAULT_FAST_TEST_BATCH_SIZE = 24
export const MAX_FAST_TEST_BATCH_SIZE = 64
/** Files whose seed timing exceeds this stay process-isolated. */
export const BATCH_SLOW_MS = 2500
/** Soft cap on the summed seed timing of one batch so no shared process becomes a long-tail straggler. */
export const DEFAULT_BATCH_BUDGET_MS = 12000
/** Upper bound on files bumped to the front of the queue by affected-first ordering. */
export const DEFAULT_AFFECTED_MAX = 48

/**
 * Process-wide opt-in flags that may be preset for a whole batch. Key → the only value a batch may
 * pin (files writing any other value, or a computed value, stay isolated).
 */
export const BATCH_ENV_FLAGS = Object.freeze({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })

/** `// @isolated` or `// @isolated: <reason>` (also `/* ... *\/` / JSDoc lines) in a file's header. */
const ISOLATED_HEADER_RE = /^[ \t]*(?:\/\/+|\/\*+|\*+)[ \t]*@isolated\b[ \t]*:?[ \t]*([^\n]*?)[ \t]*(?:\*\/)?[ \t]*$/m
/** Only the header counts: the first lines of the file, before test bodies. */
const ISOLATED_HEADER_SCAN_CHARS = 4096

/** Explicit `@isolated` header: `{ reason }` (possibly empty) when present, else null. */
export function parseIsolatedHeader(source) {
  const m = ISOLATED_HEADER_RE.exec(String(source ?? '').slice(0, ISOLATED_HEADER_SCAN_CHARS))
  return m ? { reason: (m[1] || '').trim() } : null
}

/** Directory fragments that always run process-isolated (replay sims). */
export const ISOLATE_DIR_RE = /(?:^|\/)sim\//
/**
 * File-basename fragments that always run process-isolated (UI/browser/perf/gate-heavy suites).
 * Anchored on the basename at name-segment boundaries: `ui-`/`ux-` only as the leading segment and
 * `e2e`/`perf` only as whole `-`-delimited segments, so `broker-aux-cookie-isolation`,
 * `telemetry-ui-model`, or `tenancy-visibility-ui-hidden` are judged on their source like any other file.
 */
export const ISOLATE_BASENAME_RE = /^(?:ui|ux)-|(?:^|-)(?:e2e|perf)(?=[-.])|playwright|(?:^|-)(?:r3-gate|r3-10|v4-m4|v6-auth)/

/** Matched isolation path fragment (`sim/`, `ux-`, `e2e`, ...) or null. */
export function isolatePathMatch(file) {
  const path = String(file ?? '').replace(/\\/g, '/')
  const dir = ISOLATE_DIR_RE.exec(path)
  if (dir) return dir[0]
  const m = ISOLATE_BASENAME_RE.exec(basename(path))
  return m ? m[0].replace(/^-/, '') : null
}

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
  // Bare `mock.*` (the process-wide tracker) isolates; test-context `t.mock.*` mocks are restored when
  // their test ends, so only `t.mock.module` (shared ESM module cache) still isolates.
  { id: 'global-mock', re: /(?<!\.\s*)\bmock\s*\.\s*(?:method|module|timers|property|getter|setter)\b|\bmock\s*\.\s*module\b/ },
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

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const FLAG_KEYS_RE = Object.keys(BATCH_ENV_FLAGS).map(escapeRe).join('|')
/**
 * Scoped batch-flag writes: `process.env.K = '<flag value>'`, a restore from a saved binding
 * (`process.env.K = prev` / `= saved.k`, never a call or computed value), and `delete process.env.K`.
 */
const SCOPED_FLAG_WRITE_RE = new RegExp(
  `process\\.env\\.(${FLAG_KEYS_RE})\\s*(?:\\?\\?=|=)(?!=)\\s*(?:(['"])([^'"\\n]*)\\2|[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*(?![\\w$.(\\[]))`,
  'g',
)
const SCOPED_FLAG_DELETE_RE = new RegExp(`delete\\s+process\\.env\\.(${FLAG_KEYS_RE})\\b`, 'g')

/**
 * Strip scoped batch-flag writes (see `BATCH_ENV_FLAGS`). Returns the flag keys written and the
 * residual source; `invalid` when a flag is assigned a literal other than its batch value.
 */
export function extractScopedEnvFlagWrites(source) {
  const text = String(source ?? '')
  const keys = new Set()
  let invalid = false
  let residual = text.replace(SCOPED_FLAG_WRITE_RE, (_m, key, _q, literal) => {
    if (literal !== undefined && literal !== BATCH_ENV_FLAGS[key]) invalid = true
    keys.add(key)
    return ''
  })
  residual = residual.replace(SCOPED_FLAG_DELETE_RE, (_m, key) => {
    keys.add(key)
    return ''
  })
  return { keys: [...keys].sort(), invalid, residual }
}

/** Env to preset in a batch child for `envProfile` (only `BATCH_ENV_FLAGS` keys are pinned). */
export function batchEnvForProfile(envProfile) {
  const env = {}
  for (const entry of String(envProfile || '').split(',')) {
    const eq = entry.indexOf('=')
    if (eq <= 0) continue
    const key = entry.slice(0, eq)
    if (Object.prototype.hasOwnProperty.call(BATCH_ENV_FLAGS, key)) env[key] = entry.slice(eq + 1)
  }
  return env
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
 * Missing `seedMs` (file not in the checked-in timing seed yet) no longer isolates on its own.
 * `quarantined: true` requests whole-file isolation (legacy); the runner instead passes
 * `quarantinedCases` (count of per-case QUARANTINE.json entries), which never isolates on its own.
 * @param {{ file: string, source?: string|null, quarantined?: boolean, quarantinedCases?: number, seedMs?: number|undefined, slowMs?: number }} input
 * @returns {{ mode: 'batch'|'isolated', reason: string, envProfile: string, quarantinedCases?: number }}
 */
export function classifyFastTestFile({ file, source, quarantined = false, quarantinedCases = 0, seedMs, slowMs = BATCH_SLOW_MS }) {
  const isolated = reason => ({ mode: 'isolated', reason, envProfile: '' })
  const header = source === null || source === undefined ? null : parseIsolatedHeader(source)
  if (header) return isolated(header.reason ? `header:@isolated: ${header.reason}` : 'header:@isolated')
  if (quarantined) return isolated('quarantined')
  const pathMatch = isolatePathMatch(file)
  if (pathMatch) return isolated(`path:${pathMatch}`)
  // Unseeded (new) files are judged on source alone; only a measured slow seed isolates on timing.
  const seeded = typeof seedMs === 'number' && Number.isFinite(seedMs)
  if (seeded && seedMs > slowMs) return isolated(`slow:${seedMs}ms`)
  if (source === null || source === undefined) return isolated('unreadable')
  const { envProfile: moduleProfile, conflicting, residual } = extractModuleEnvProfile(source)
  if (conflicting) return isolated('global:env-profile-conflict')
  const scoped = extractScopedEnvFlagWrites(residual)
  if (scoped.invalid) return isolated('global:env-flag-value')
  const entries = new Set(moduleProfile ? moduleProfile.split(',') : [])
  for (const key of scoped.keys) {
    const pinned = `${key}=${BATCH_ENV_FLAGS[key]}`
    if (!entries.has(pinned) && [...entries].some(e => e.startsWith(`${key}=`))) return isolated('global:env-profile-conflict')
    entries.add(pinned)
  }
  const hits = scanGlobalMutation(scoped.residual)
  if (hits.length > 0) return isolated(`global:${hits[0]}`)
  const envProfile = [...entries].sort().join(',')
  const reason = scoped.keys.length > 0 ? 'env-flag' : envProfile ? 'env-profile' : 'pure'
  const cls = { mode: 'batch', reason, envProfile }
  return quarantinedCases > 0 ? { ...cls, quarantinedCases } : cls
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

/**
 * Seed-only expected duration for shard packing. Every CI shard computes its own partition on a
 * different host, so only the checked-in seed (never host timing history) may feed it; files the seed
 * does not know yet are estimated at the seed median (100ms granularity), or 1s with no seed at all.
 * @param {Map<string, number>} seed
 */
export function seedExpectedMs(seed) {
  const values = [...seed.values()].filter(ms => Number.isFinite(ms) && ms >= 0).sort((a, b) => a - b)
  const fallback = values.length > 0 ? values[Math.floor((values.length - 1) / 2)] : 1000
  return file => {
    const ms = seed.get(file)
    return typeof ms === 'number' && Number.isFinite(ms) && ms >= 0 ? ms : fallback
  }
}

/**
 * Cardinality slot rule for spreading `total` items over `bins` bins so that every bin ends with
 * floor(total/bins) or ceil(total/bins) items: a bin below the floor may always take one more, and a
 * bin at the floor may take one more only while fewer than `total % bins` bins already hold the ceil.
 */
function slotRule(total, bins) {
  const floor = Math.floor(total / bins)
  const extra = total % bins
  return (count, atCeil) => count < floor || (extra > 0 && count === floor && atCeil < extra)
}

/**
 * Deterministic greedy longest-first (LPT) shard packing for `run-fast-tests.sh --shard k/N`.
 * Files are placed slowest-first onto the shard with the least expected work so far, so heavy suites
 * spread across shards instead of clustering by name. Constraints (both hard): every shard holds
 * floor(n/N) or ceil(n/N) files, and each `stratumOf` class (packed in ascending stratum order) is
 * spread the same way, so e.g. the UI-class suites stay evenly split. Ties break on fewer files, then
 * lower shard index; inputs are de-duplicated and sorted first, so the partition depends only on the
 * file set and `expectedMs`, never on discovery order: every shard computes the identical partition.
 * Shards are returned heaviest-first, so the LAST shard is always the lightest (CI pins extra
 * one-shard steps, e.g. e2e-ui build-artifact contracts, to shard N).
 * @param {{ files: string[], shardTotal: number, expectedMs: (file: string) => number, stratumOf?: (file: string) => number }} input
 * @returns {Array<{ files: string[], expectedMs: number }>} one entry per shard (index k-1), files sorted
 */
export function packShards({ files, shardTotal, expectedMs, stratumOf = () => 0 }) {
  const total = Math.floor(Number(shardTotal))
  if (!Number.isInteger(total) || total < 1) throw new Error(`packShards: invalid shardTotal ${shardTotal}`)
  const unique = [...new Set(files)].sort()
  const msOf = new Map(unique.map(f => [f, Math.max(0, Number(expectedMs(f)) || 0)]))
  const shards = Array.from({ length: total }, () => ({ files: [], expectedMs: 0 }))
  const globalOk = slotRule(unique.length, total)
  const strata = new Map()
  for (const f of unique) {
    const key = Number(stratumOf(f)) || 0
    if (!strata.has(key)) strata.set(key, [])
    strata.get(key).push(f)
  }
  for (const key of [...strata.keys()].sort((a, b) => a - b)) {
    const items = strata.get(key).sort((a, b) => msOf.get(b) - msOf.get(a) || a.localeCompare(b))
    const stratumOk = slotRule(items.length, total)
    const inStratum = new Array(total).fill(0)
    for (const f of items) {
      const atCeilGlobal = shards.filter(s => s.files.length > Math.floor(unique.length / total)).length
      const atCeilStratum = inStratum.filter(c => c > Math.floor(items.length / total)).length
      const open = shards.map((_, k) => k).filter(k => globalOk(shards[k].files.length, atCeilGlobal))
      const both = open.filter(k => stratumOk(inStratum[k], atCeilStratum))
      let best = -1
      for (const k of both.length > 0 ? both : open) {
        if (best < 0) best = k
        else {
          const a = shards[k]
          const b = shards[best]
          if (a.expectedMs < b.expectedMs || (a.expectedMs === b.expectedMs && a.files.length < b.files.length)) best = k
        }
      }
      shards[best].files.push(f)
      shards[best].expectedMs += msOf.get(f)
      inStratum[best] += 1
    }
  }
  for (const s of shards) s.files.sort()
  const firstFile = s => s.files[0] ?? ''
  return shards.sort(
    (a, b) => b.expectedMs - a.expectedMs || b.files.length - a.files.length || firstFile(a).localeCompare(firstFile(b)),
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

/**
 * Static scheduling census (`node scripts/lib/fast-test-batches.mjs [--json] [--list]`): classify every
 * fast-discovered test file exactly as `run-fast-tests.sh` does from checked-in inputs (EXCLUDE_SPECS,
 * tests/QUARANTINE.json, scripts/fast-test-timings.json) and print isolated/batched counts by reason.
 * Host-side learned interference isolation is intentionally ignored (it is per-host and expires).
 */
async function runCensusCli(argv) {
  const { readFileSync, readdirSync } = await import('node:fs')
  const { join } = await import('node:path')
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
  const read = rel => readFileSync(join(repoRoot, rel), 'utf8')
  const excluded = new Set([...read('scripts/run-fast-tests.sh').matchAll(/^\s*"[\w-]+\|(tests\/[^|"]+)\|/gm)].map(m => m[1]))
  const files = []
  for (const dir of ['tests', 'tests/sim', 'tests/kernel-prop', 'tests/chaos']) {
    let names = []
    try { names = readdirSync(join(repoRoot, dir)) } catch { continue }
    for (const n of names) if (n.endsWith('.test.ts') && !excluded.has(`${dir}/${n}`)) files.push(`${dir}/${n}`)
  }
  files.sort()
  const quarantinedCases = new Map()
  try {
    for (const e of JSON.parse(read('tests/QUARANTINE.json')).entries || []) quarantinedCases.set(e.file, (quarantinedCases.get(e.file) || 0) + 1)
  } catch { /* none */ }
  let seed = {}
  try { seed = JSON.parse(read('scripts/fast-test-timings.json')).files || {} } catch { /* none */ }
  const byReason = new Map()
  const isolatedFiles = []
  let batchedQuarantined = 0
  let batchedEnvFlag = 0
  for (const file of files) {
    let source = null
    try { source = read(file) } catch { /* unreadable */ }
    const cls = classifyFastTestFile({ file, source, quarantinedCases: quarantinedCases.get(file) || 0, seedMs: seed[file] })
    if (cls.mode !== 'isolated') {
      if (cls.quarantinedCases) batchedQuarantined += 1
      if (cls.reason === 'env-flag') batchedEnvFlag += 1
      continue
    }
    const bucket = cls.reason.replace(/^(slow|path):.*/, '$1').replace(/^(header:@isolated):.*/, '$1')
    byReason.set(bucket, (byReason.get(bucket) || 0) + 1)
    isolatedFiles.push({ file, reason: cls.reason })
  }
  const summary = {
    fastFiles: files.length,
    isolated: isolatedFiles.length,
    batched: files.length - isolatedFiles.length,
    batchedWithQuarantinedCases: batchedQuarantined,
    batchedViaEnvFlagProfile: batchedEnvFlag,
    byReason: Object.fromEntries([...byReason].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))),
  }
  if (argv.includes('--json')) {
    console.log(JSON.stringify(argv.includes('--list') ? { ...summary, isolatedFiles } : summary, null, 2))
    return
  }
  const pct = files.length ? Math.round((100 * isolatedFiles.length) / files.length) : 0
  console.log(
    `fast-test census: ${files.length} fast files, ${isolatedFiles.length} isolated (${pct}%), ${summary.batched} batchable ` +
      `(${batchedQuarantined} with case-level quarantine, ${batchedEnvFlag} via env-flag profile)`,
  )
  for (const [reason, n] of Object.entries(summary.byReason)) console.log(`  ${String(n).padStart(4)}  ${reason}`)
  if (argv.includes('--list')) for (const { file, reason } of isolatedFiles) console.log(`${reason}\t${file}`)
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  await runCensusCli(process.argv.slice(2))
}
