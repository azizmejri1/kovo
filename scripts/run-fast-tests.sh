#!/usr/bin/env bash
# Unified fast zero-LLM verification gate + parallel hermetic test runner (`cq-3-merge-gate`, `R2-02`).
#
# Runs:
#   1. npx tsc --noEmit                         (skipped with --suites-only or --check-only)
#   2. bash scripts/worker-gate.sh              (skipped with --suites-only or --check-only)
#   3. Per-case v2 QUARANTINE.json validation + recursive orphan-test check + all non-excluded
#      fast zero-LLM tests/*.test.ts and tests/{sim,kernel-prop,chaos}/*.test.ts suites
#      (INCLUDING files with per-case quarantine entries)
#      in parallel via `node --test` under `scripts/runtime-profile.ts` hermetic env + hardened
#      Node flags, with TAP per-case drift detection and 2-pass stale-entry verification.
#
# UI tier (Test-Suite v2 Move 2a): real Playwright/Chromium suites live in tests/ui/*.test.ts and are
# NOT part of the default backend fast gate (zero Chromium launches there). `--ui-only` runs just the
# UI tier and `--include-ui` runs both; UI suites never share a process (always isolated) and at most
# KOVO_UI_TEST_JOBS (default 4, also capped by --jobs) run concurrently so Chromium never stampedes.
# UI_TIER_PINNED lists top-level real-Chromium suites that belong to the UI tier but cannot be git mv'd
# yet. Backend suites run with PLAYWRIGHT_BROWSERS_PATH pointed at a missing sentinel, so any backend
# Chromium launch fails loudly (CI fast-tests installs no browser); KOVO_FAST_TEST_ALLOW_CHROMIUM=1
# opts out. tests/t2-ui-tier-split.test.ts guards that no top-level suite imports Playwright again.
#
# Scheduling: CPU/memory-aware default concurrency (4..24 from os.availableParallelism());
# longest-expected-first (LPT) ordering from per-file timing history; shared NODE_COMPILE_CACHE for
# child processes; `--json` reports per-file `files[].ms` and `files[].mode`.
# Shared-process batching (VELOCITY c, scripts/lib/fast-test-batches.mjs): conservatively classified
# pure unit files (fast seed timing, no process-global mutation, no `// @isolated` header; per-case
# quarantine entries do NOT isolate a file) share one `node --test --test-isolation=none f1 f2 ...`
# process per batch, with batch env flags (KOVO_ALLOW_LOCAL_LAB=1) pinned per env profile; TAP is
# split back into exact per-file segments. A batch whose only failures are quarantined cases is
# accepted; any other failing/crashing/mis-attributed batch is re-run file-by-file isolated, so
# per-file attribution and quarantine matching are unchanged. Everything else stays one hermetic
# process per file. Affected-first: test files matching `git diff main...HEAD` + working-tree
# changes run at the front of the queue. Contention-flake retry (scripts/run-fast-tests.mjs
# runIsolatedFlakeRetries): a file that failed while overlapping another in-flight unit is re-run ONCE
# serially after the pool drains; a 2nd failure stays a hard FAIL, an isolated pass is reported as
# FLAKY_PASS and appended to ${KOVO_STATE_DIR:-$HOME/.config/kovo}/flake-ledger.jsonl (never silent).
# Opt out with --no-flake-retry or KOVO_NO_FLAKE_RETRY=1.
#
# Usage:
#   bash scripts/run-fast-tests.sh
#   bash scripts/run-fast-tests.sh --quarantine tests/QUARANTINE.json
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --shard 1/6
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --file tests/foo.test.ts
#   bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json [--now YYYY-MM-DD]
#   bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json   # tests/ui only
#   bash scripts/run-fast-tests.sh --suites-only --include-ui --quarantine tests/QUARANTINE.json
#   KOVO_UI_TEST_JOBS=2 ...                 # max concurrent tests/ui Chromium suites (default 4)
#   KOVO_FAST_TEST_ALLOW_CHROMIUM=1 ...     # let backend suites find the host Playwright Chromium
#   KOVO_FAST_TEST_JOBS=12 bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json
#   KOVO_FAST_TEST_COMPILE_CACHE=0 ...      # disable the shared V8/TS compile cache
#   KOVO_FAST_TEST_TIMINGS=0 ...            # ignore/skip updating host timing history (seed only)
#   KOVO_FAST_TEST_BATCH_SIZE=0 ...         # disable shared-process batching (1 process per file)
#   KOVO_FAST_TEST_BATCH_SIZE=24 ...        # max files per shared batch (default 16)
#   KOVO_AFFECTED_FIRST=0 ...               # disable affected-first ordering (default on)
#   KOVO_NO_FLAKE_RETRY=1 ...               # no isolated contention-flake retry (same as --no-flake-retry)
#   KOVO_FAST_TEST_BATCH_SEED=<seed.json>   # batch-classification seed (default scripts/fast-test-timings.json)
#   bash scripts/run-fast-tests.sh --suites-only --pool                  # 2-box sharding across local + kovo-worker-1 (or KOVO_FAST_TESTS_POOL=1)
#   bash scripts/run-fast-tests.sh --suites-only --update-timings-seed   # refresh scripts/fast-test-timings.json
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

QUARANTINE_PATH=""
SUITES_ONLY=0
CHECK_ONLY=0
NOW_DATE=""
TESTS_DIR="tests"
JOBS_OVERRIDE=""
JSON_OUT=0
UPDATE_TIMINGS_SEED=0
SKIP_GIT_CAP_CHECK=0
SHARD_SPEC=""
BACKLOG_PATH=""
PREV_QUARANTINE_PATH=""
FORBID_KERNEL_VERDICTS=0
ONLY_FILES=()
FILES_FROM=""
UI_MODE="exclude"
POOL_MODE=0
PRINT_TIMEOUTS=0
if [[ "${KOVO_FAST_TESTS_POOL:-0}" == "1" || "${KOVO_FAST_TESTS_POOL:-}" == "true" ]]; then
  POOL_MODE=1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quarantine) QUARANTINE_PATH="${2:?--quarantine requires a path}"; shift 2;;
    --backlog) BACKLOG_PATH="${2:?--backlog requires a path}"; shift 2;;
    --prev-quarantine) PREV_QUARANTINE_PATH="${2:?--prev-quarantine requires a path}"; shift 2;;
    --forbid-kernel-verdicts) FORBID_KERNEL_VERDICTS=1; shift;;
    --suites-only) SUITES_ONLY=1; shift;;
    --check-only) CHECK_ONLY=1; SUITES_ONLY=1; shift;;
    --now) NOW_DATE="${2:?--now requires YYYY-MM-DD}"; shift 2;;
    --tests-dir) TESTS_DIR="${2:?--tests-dir requires a directory}"; shift 2;;
    --jobs) JOBS_OVERRIDE="${2:?--jobs requires an integer}"; shift 2;;
    --shard) SHARD_SPEC="${2:?--shard requires <k>/<N>}"; shift 2;;
    --shard=*) SHARD_SPEC="${1#--shard=}"; shift;;
    --file) ONLY_FILES+=("${2:?--file requires a test file path}"); shift 2;;
    --file=*) ONLY_FILES+=("${1#--file=}"); shift;;
    --files-from) FILES_FROM="${2:?--files-from requires a file path}"; shift 2;;
    --files-from=*) FILES_FROM="${1#--files-from=}"; shift;;
    --pool) POOL_MODE=1; shift;;
    --no-pool) POOL_MODE=0; shift;;
    --json) JSON_OUT=1; shift;;
    --update-timings-seed) UPDATE_TIMINGS_SEED=1; shift;;
    --skip-git-cap-check) SKIP_GIT_CAP_CHECK=1; shift;;
    --ui-only) UI_MODE="only"; shift;;
    --include-ui) UI_MODE="include"; shift;;
    --print-timeouts) PRINT_TIMEOUTS=1; SUITES_ONLY=1; shift;;
    --no-flake-retry) export KOVO_NO_FLAKE_RETRY=1; shift;;
    -h|--help) sed -n '2,/^set -uo pipefail$/{/^set -uo pipefail$/!p}' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if [[ -n "$FILES_FROM" ]]; then
  if [[ ! -f "$FILES_FROM" ]]; then
    echo "FAIL: --files-from file not found: $FILES_FROM" >&2
    exit 2
  fi
  while IFS= read -r _kovo_ff_line || [[ -n "$_kovo_ff_line" ]]; do
    _kovo_ff_line="${_kovo_ff_line%$'\r'}"
    [[ -n "$_kovo_ff_line" ]] && ONLY_FILES+=("$_kovo_ff_line")
  done < "$FILES_FROM"
  unset _kovo_ff_line
fi

SHARD_INDEX=""
SHARD_TOTAL=""
if [[ -n "$SHARD_SPEC" ]]; then
  if [[ ! "$SHARD_SPEC" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
    echo "FAIL: invalid --shard value '$SHARD_SPEC' (expected <k>/<N> with integers 1 <= k <= N)" >&2
    exit 2
  fi
  SHARD_INDEX="${BASH_REMATCH[1]}"
  SHARD_TOTAL="${BASH_REMATCH[2]}"
  if (( SHARD_INDEX < 1 || SHARD_INDEX > SHARD_TOTAL )); then
    echo "FAIL: invalid --shard value '$SHARD_SPEC' (require 1 <= k <= N)" >&2
    exit 2
  fi
fi

if [[ "$CHECK_ONLY" -eq 0 && ! -d node_modules ]]; then
  echo "FAIL: node_modules missing — run 'npm ci' (or symlink main checkout's node_modules) first." >&2
  exit 2
fi

# Protect /tmp tmpfs by defaulting TMPDIR to a per-run subdir under
# ${KOVO_TMPDIR:-$HOME/guardian-bench-tmp} when TMPDIR is unset/empty,
# bridged via a short /tmp/kt-XXXX symlink whenever the real path exceeds 24 bytes
# so Linux AF_UNIX sun_path (108-byte cap) stays short while bytes live on disk.
RUN_TMPDIR=""
RUN_TMPDIR_LINK=""
cleanup_run_tmpdir() {
  if [[ -n "${RUN_TMPDIR_LINK:-}" && ( -L "$RUN_TMPDIR_LINK" || -e "$RUN_TMPDIR_LINK" ) ]]; then
    rm -f "$RUN_TMPDIR_LINK" >/dev/null 2>&1 || true
  fi
  if [[ -n "${RUN_TMPDIR:-}" && -e "$RUN_TMPDIR" ]]; then
    rm -rf "$RUN_TMPDIR" >/dev/null 2>&1 || true
  fi
}
if [[ -z "${TMPDIR:-}" ]]; then
  _kovo_tmp_base="${KOVO_TMPDIR:-${HOME:+${HOME}/guardian-bench-tmp}}"
  if [[ -n "$_kovo_tmp_base" && -d "$_kovo_tmp_base" && -w "$_kovo_tmp_base" ]]; then
    if _kovo_tmp_abs="$(cd "$_kovo_tmp_base" 2>/dev/null && pwd)"; then
      trap cleanup_run_tmpdir EXIT
      RUN_TMPDIR="$(mktemp -d "${_kovo_tmp_abs%/}/kg-XXXXXX")"
      if (( ${#RUN_TMPDIR} > 24 )) && [[ -d /tmp && -w /tmp ]]; then
        _kovo_link_attempt=0
        while (( _kovo_link_attempt < 16 )); do
          _kovo_cand="$(mktemp -u /tmp/kt-XXXX)"
          if ln -s "$RUN_TMPDIR" "$_kovo_cand" 2>/dev/null; then
            RUN_TMPDIR_LINK="$_kovo_cand"
            break
          fi
          _kovo_link_attempt=$(( _kovo_link_attempt + 1 ))
        done
        unset _kovo_link_attempt _kovo_cand
      fi
      if [[ -n "$RUN_TMPDIR_LINK" ]]; then
        export TMPDIR="$RUN_TMPDIR_LINK"
      else
        export TMPDIR="$RUN_TMPDIR"
      fi
    fi
    unset _kovo_tmp_abs
  fi
  unset _kovo_tmp_base
fi

export NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=2048}"

# Categorized, documented exclude list for non-fast tests/*.test.ts suites (tier|file|reason).
# Every tests/**/*.test.ts file must be either fast-run (possibly with per-case quarantine entries)
# or in this categorized list.
EXCLUDE_SPECS=(
  # docker-live: Live-LLM / Docker-daemon / real kovo-worker:v4 container suites
  "docker-live|tests/boundaries.test.ts|requires Docker daemon + live-LLM env checks"
  "docker-live|tests/v2-upgrades.test.ts|spawns real Docker worker container for source audit"
  "docker-live|tests/v3-boundaries.test.ts|spawns real Docker worker & LabRunner containers"
  "docker-live|tests/v4-boundaries.test.ts|spawns real Docker worker & multi-service LabRunner"
  "docker-live|tests/v4-e2e-tiers.test.ts|322-test full Docker + Playwright E2E matrix (>60s)"
  "docker-live|tests/v4-m1-schema-verify-routing.test.ts|M1.7 runs real Docker LinuxWorkerBackend"
  "docker-live|tests/v4-m3-worker-sast-templates.test.ts|runs real kovo-worker:v4 SAST container tests"
  "docker-live|tests/v4-m5-lab-iast-ui.test.ts|M5-4 runs real Docker multi-service LabRunner"
  "docker-live|tests/v5-gate-worker-lifecycle.test.ts|Docker-gated container lifecycle/reclaim tests"
  "docker-live|tests/v5-m4-sast-templates-patch.test.ts|Docker-gated kovo-worker:v4 SAST template tests"
  "docker-live|tests/v6-verify.test.ts|Docker-gated kovo-worker:v4 verification tests"

  # ui-broken: tests/ui suites already failing on main before the Move 2a eviction (they were excluded and
  # never ran in CI). Kept out of --ui-only so e2e-ui stays green; fix and drop the entry to enable.
  "ui-broken|tests/ui/e2e-findings-ux.test.ts|pre-existing on main: 'footer: Copy fix prompt' case fails (12/13 pass); per-case quarantine needs the QUARANTINE.json lease"

  # golden-e2e-slow: 50s golden multi-hop E2E (run explicitly with `node --test tests/v8-seam1-golden-e2e.test.ts`;
  # the external benchmark regression floor also drives it against this checkout)
  "golden-e2e-slow|tests/v8-seam1-golden-e2e.test.ts|50s golden multi-hop E2E suite (run explicitly, never in the fast gate)"
)

# UI tier members that still live at top level (tier|file|reason): real-Chromium suites that run with
# --ui-only / --include-ui (CI e2e-ui job), never in the backend fast gate. Each entry names what blocks
# its `git mv` into tests/ui/; move it (and drop the entry) once that lease frees.
UI_TIER_PINNED=(
  "ui-pinned|tests/ux-consent-sticky.test.ts|Playwright UI suite; git mv blocked on path-keyed scripts/check-test-shape.ts baselines"
  "ui-pinned|tests/ux-round0-stepper.test.ts|Playwright UI suite; git mv blocked on path-keyed scripts/check-test-shape.ts baselines"
  "ui-pinned|tests/ux-zero-persona-warn.test.ts|Playwright UI suite; git mv blocked on path-keyed scripts/check-test-shape.ts baselines"
  "ui-pinned|tests/universal-browser-auth.test.ts|real Chromium via src browser-session helpers; git mv blocked on check-test-shape.ts baselines"
  "ui-pinned|tests/ux-wave-settings-auth.test.ts|real Chromium via persona-auth adapters; git mv blocked on QUARANTINE.json entry + check-test-shape.ts baselines"
  "ui-pinned|tests/v4-m2-broker-browser-probes.test.ts|real Chromium ScopedBrowser sessions; git mv blocked on QUARANTINE.json entries"
  "ui-pinned|tests/v3-protocol-browser.test.ts|real Chromium ScopedBrowser/browser_chain sessions (indirect launch via src/server, no Playwright import so tests/ui/ Playwright-suite guard blocks git mv)"
  "ui-pinned|tests/v7-cut3e-retire.test.ts|real Chromium browser_sink confirm/retest (indirect launch via src/server floor-recipe browserSessionSeam, no Playwright import so tests/ui/ guard blocks git mv)"
)

gate_fail=0

if (( SUITES_ONLY == 0 )); then
  echo "== 1/3 Typecheck (npx tsc --noEmit)"
  if npx tsc --noEmit; then
    echo "PASS: tsc --noEmit"
  else
    echo "FAIL: tsc --noEmit" >&2
    gate_fail=1
  fi

  echo
  echo "== 2/3 Worker gate (bash scripts/worker-gate.sh)"
  if bash scripts/worker-gate.sh; then
    echo "PASS: worker-gate.sh"
  else
    echo "FAIL: worker-gate.sh" >&2
    gate_fail=1
  fi

  echo
  echo "== 3/3 Fast zero-LLM unit suites (hermetic node --test in parallel)"
fi

# CPU-, load- and memory-aware default concurrency from the single authoritative helper
# (scripts/run-fast-tests.mjs computeAdaptiveConcurrency): ~55% of cores clamped to [4, 16], shrunk
# when load1 already exceeds half the cores (except on dedicated CI runners), and capped at ~1.5 GiB
# RAM per job. Override: --jobs N, KOVO_FAST_TEST_JOBS=N (1..48), or KOVO_TEST_CONCURRENCY=N.
DEFAULT_JOBS="$(node "${ROOT}/scripts/run-fast-tests.mjs" --print-adaptive-concurrency 2>/dev/null || echo 8)"
if ! [[ "$DEFAULT_JOBS" =~ ^[0-9]+$ ]]; then DEFAULT_JOBS=8; fi

JOBS="${JOBS_OVERRIDE:-${KOVO_FAST_TEST_JOBS:-$DEFAULT_JOBS}}"
if (( JOBS > 48 )); then JOBS=48; fi
if (( JOBS < 1 )); then JOBS=1; fi

# Shared V8 code cache + TypeScript type-strip cache for child `node --test` processes. Every fast
# suite re-imports the same multi-MB src/server/** graph; caching compiled code roughly halves
# per-file startup. Content-hash keyed and Node-version namespaced, so it never changes semantics
# (stale entries are rejected); it lives outside per-file sandboxes and holds no test state.
# Disable with KOVO_FAST_TEST_COMPILE_CACHE=0.
_kovo_cc="${KOVO_FAST_TEST_COMPILE_CACHE:-}"
if [[ "$_kovo_cc" == "0" || "$_kovo_cc" == "off" ]]; then
  FAST_TEST_COMPILE_CACHE_DIR=""
else
  FAST_TEST_COMPILE_CACHE_DIR="${_kovo_cc:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/kovo/node-compile-cache}"
  # Entries are keyed per absolute module path, so every worktree adds ~150-200 MB; reset the cache
  # once it exceeds KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB (a vanished entry is just a cache miss for
  # any concurrently running gate).
  _kovo_cc_max_mb="${KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB:-2048}"
  if [[ -d "$FAST_TEST_COMPILE_CACHE_DIR" ]]; then
    _kovo_cc_mb="$(du -sm "$FAST_TEST_COMPILE_CACHE_DIR" 2>/dev/null | cut -f1)"
    if [[ "${_kovo_cc_mb:-0}" =~ ^[0-9]+$ && "$_kovo_cc_max_mb" =~ ^[0-9]+$ ]] && (( _kovo_cc_mb > _kovo_cc_max_mb )); then
      rm -rf "$FAST_TEST_COMPILE_CACHE_DIR" 2>/dev/null || true
    fi
  fi
  unset _kovo_cc_mb _kovo_cc_max_mb
  mkdir -p "$FAST_TEST_COMPILE_CACHE_DIR" 2>/dev/null || FAST_TEST_COMPILE_CACHE_DIR=""
fi
unset _kovo_cc
# Per-file wall-time history (host-side, outside the repo) drives LPT scheduling; falls back to the
# checked-in seed scripts/fast-test-timings.json. Disable updates with KOVO_FAST_TEST_TIMINGS=0.
FAST_TEST_TIMINGS_PATH="${KOVO_FAST_TEST_TIMINGS:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/kovo/fast-test-timings.json}"
export FAST_TEST_COMPILE_CACHE_DIR FAST_TEST_TIMINGS_PATH
export FAST_TEST_UPDATE_TIMINGS_SEED="$UPDATE_TIMINGS_SEED"

EXCLUDED_JOINED="$(printf '%s\n' "${EXCLUDE_SPECS[@]}")"
ONLY_FILES_JOINED=""
if (( ${#ONLY_FILES[@]} > 0 )); then
  ONLY_FILES_JOINED="$(printf '%s\n' "${ONLY_FILES[@]}")"
fi
export EXCLUDED_JOINED FAST_TEST_JOBS="$JOBS"
export FAST_TEST_ONLY_FILES="$ONLY_FILES_JOINED"
export FAST_TEST_QUARANTINE="$QUARANTINE_PATH"
export FAST_TEST_CHECK_ONLY="$CHECK_ONLY"
export FAST_TEST_NOW="$NOW_DATE"
export FAST_TEST_DIR="$TESTS_DIR"
export FAST_TEST_JSON="$JSON_OUT"
export FAST_TEST_SKIP_GIT_CAP="$SKIP_GIT_CAP_CHECK"
export FAST_TEST_SHARD_INDEX="$SHARD_INDEX"
export FAST_TEST_SHARD_TOTAL="$SHARD_TOTAL"
export FAST_TEST_BACKLOG="$BACKLOG_PATH"
export FAST_TEST_PREV_QUARANTINE="$PREV_QUARANTINE_PATH"
export FAST_TEST_FORBID_KERNEL_VERDICTS="$FORBID_KERNEL_VERDICTS"
export FAST_TEST_BATCH_SIZE="${KOVO_FAST_TEST_BATCH_SIZE:-}"
export FAST_TEST_AFFECTED_FIRST="${KOVO_AFFECTED_FIRST:-1}"
export FAST_TEST_AFFECTED_BASE="${KOVO_AFFECTED_BASE:-main}"
export FAST_TEST_BATCH_SEED="${KOVO_FAST_TEST_BATCH_SEED:-}"
export FAST_TEST_UI_MODE="$UI_MODE"
export FAST_TEST_UI_JOBS="${KOVO_UI_TEST_JOBS:-4}"
export FAST_TEST_ALLOW_CHROMIUM="${KOVO_FAST_TEST_ALLOW_CHROMIUM:-0}"
export FAST_TEST_POOL="$POOL_MODE"
export FAST_TEST_PRINT_TIMEOUTS="$PRINT_TIMEOUTS"
UI_PINNED_JOINED="$(printf '%s\n' "${UI_TIER_PINNED[@]}")"
export UI_PINNED_JOINED

node --input-type=module <<'EOF'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

const repoRoot = resolve('.')
const tiersMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/test-tiers.ts')).href)
const profileMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/runtime-profile.ts')).href)

const {
  DEFAULT_STREAM_BACKLOG_REL,
  isCoreGateInvariantTestFile,
  isExplicitVerdictQuarantineEntry,
  isGenericTriageOwner,
  isKernelOrCriticalTestFile,
  isKernelVerdictTriageClass,
  isLiveBacklogOwner,
  MAX_KERNEL_QUARANTINE_DAYS,
  readStreamBacklog,
  readTestFileTags,
  VALID_QUARANTINE_ASSERTION_KINDS,
  VALID_QUARANTINE_TRIAGE_CLASSES,
} = tiersMod

const {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  prepareHermeticTestDir,
  parseTapOutput,
} = profileMod

const testsDirArg = process.env.FAST_TEST_DIR || 'tests'
const isDefaultTestsDir = testsDirArg === 'tests'
const testsDirAbs = resolve(testsDirArg)
const checkOnly = process.env.FAST_TEST_CHECK_ONLY === '1'
const jsonOut = process.env.FAST_TEST_JSON === '1'
const quarantinePath = (process.env.FAST_TEST_QUARANTINE || '').trim()
const backlogPathArg = (process.env.FAST_TEST_BACKLOG || '').trim()
const prevQuarantineArg = (process.env.FAST_TEST_PREV_QUARANTINE || '').trim()
const forbidKernelVerdicts = process.env.FAST_TEST_FORBID_KERNEL_VERDICTS === '1'
const todayStr = (process.env.FAST_TEST_NOW || '').trim() || new Date().toISOString().slice(0, 10)
const jobs = Math.max(1, Number(process.env.FAST_TEST_JOBS) || 8)
const uiMode = ['only', 'include'].includes(process.env.FAST_TEST_UI_MODE || '') ? process.env.FAST_TEST_UI_MODE : 'exclude'
// Max concurrent tests/ui Chromium suites (never above the overall job count).
const uiJobs = Math.max(1, Math.min(jobs, Number(process.env.FAST_TEST_UI_JOBS) || 4))
// Backend suites get a missing Playwright browsers dir so a leaked Chromium launch fails loudly
// (parity with CI fast-tests, which installs no browser). UI-tier suites keep the real browsers.
const allowBackendChromium = process.env.FAST_TEST_ALLOW_CHROMIUM === '1'
const NO_CHROMIUM_SENTINEL = '/nonexistent/kovo-backend-fast-gate-has-no-chromium--move-real-browser-suites-to-tests-ui'
// GHA runners are ~2x slower than dev hosts: CI gets 2x per-case and per-file test timeouts so a
// slow shared runner never red-locks main on a test that passes locally. Local runs keep the fast
// 25000ms / 55s budgets so local slow-test warnings still fire early.
const IS_CI = process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true'
const CI_TIMEOUT_SCALE = IS_CI ? 2 : 1
const CASE_TEST_TIMEOUT_MS = 25_000 * CI_TIMEOUT_SCALE
const FILE_TIMEOUT_MS = 55_000 * CI_TIMEOUT_SCALE
// UI suites drive real Chromium (20-80s per file): longer per-test and per-file ceilings.
const UI_TEST_TIMEOUT_MS = 180_000 * CI_TIMEOUT_SCALE
const UI_FILE_TIMEOUT_MS = 600_000
// Shared-process batch kill ceiling (scaled with the per-file budget on CI).
const BATCH_TIMEOUT_CAP_MS = 180_000 * CI_TIMEOUT_SCALE
if (process.env.FAST_TEST_PRINT_TIMEOUTS === '1') {
  const budgets = { isCi: IS_CI, caseTimeoutMs: CASE_TEST_TIMEOUT_MS, fileTimeoutMs: FILE_TIMEOUT_MS }
  Object.assign(budgets, { uiCaseTimeoutMs: UI_TEST_TIMEOUT_MS, uiFileTimeoutMs: UI_FILE_TIMEOUT_MS })
  console.log(JSON.stringify({ ...budgets, batchTimeoutCapMs: BATCH_TIMEOUT_CAP_MS }))
  process.exit(0)
}
const skipGitCapCheck = process.env.FAST_TEST_SKIP_GIT_CAP === '1' || !isDefaultTestsDir
const shardIndexRaw = (process.env.FAST_TEST_SHARD_INDEX || '').trim()
const shardTotalRaw = (process.env.FAST_TEST_SHARD_TOTAL || '').trim()
const shardActive = Boolean(shardIndexRaw || shardTotalRaw)
const shardIndex = shardActive ? Number(shardIndexRaw) : 0
const shardTotal = shardActive ? Number(shardTotalRaw) : 0
if (
  shardActive &&
  (!Number.isInteger(shardIndex) || !Number.isInteger(shardTotal) || shardIndex < 1 || shardIndex > shardTotal)
) {
  console.error(`FAIL: invalid --shard '${shardIndexRaw}/${shardTotalRaw}' (expected integers 1 <= k <= N)`)
  process.exit(2)
}

const onlyFilesRaw = (process.env.FAST_TEST_ONLY_FILES || '')
  .split(/\r?\n/)
  .map(s => s.trim())
  .filter(Boolean)
const onlyFilesActive = onlyFilesRaw.length > 0
if (onlyFilesActive && shardActive) {
  console.error('FAIL: --file cannot be combined with --shard')
  process.exit(2)
}
const onlyFiles = onlyFilesActive
  ? [...new Set(onlyFilesRaw.map(raw => {
      const norm = raw.replace(/\\/g, '/').replace(/^\.\//, '')
      if (norm.startsWith('/')) {
        return relative(repoRoot, norm).split(sep).join(posix.sep)
      }
      return norm
    }))].sort()
  : []

const excludedMap = new Map()
for (const line of (process.env.EXCLUDED_JOINED || '').split(/\r?\n/)) {
  const trimmed = line.trim()
  if (!trimmed) continue
  const [tier, file, ...rest] = trimmed.split('|')
  if (tier && file) excludedMap.set(file, { tier, reason: rest.join('|') })
}

const uiPinnedMap = new Map()
for (const line of (process.env.UI_PINNED_JOINED || '').split(/\r?\n/)) {
  const trimmed = line.trim()
  if (!trimmed) continue
  const [tier, file, ...rest] = trimmed.split('|')
  if (tier && file) uiPinnedMap.set(file, { tier, reason: rest.join('|') })
}

function discoverTestFilesRecursive(dirAbs, baseAbs, out = []) {
  if (!existsSync(dirAbs)) return out
  const entries = readdirSync(dirAbs, { withFileTypes: true })
  entries.sort((a, b) => a.name.localeCompare(b.name))
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue
    const full = join(dirAbs, entry.name)
    if (entry.isDirectory()) {
      discoverTestFilesRecursive(full, baseAbs, out)
    } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
      const relFromBase = relative(baseAbs, full).split(sep).join(posix.sep)
      out.push(`tests/${relFromBase}`)
    }
  }
  return out
}

function isValidIsoDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false
  const [y, m, d] = s.split('-').map(Number)
  const dt = new Date(Date.UTC(y, m - 1, d))
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d
}

function diffCalendarDays(laterIso, earlierIso) {
  const [y1, m1, d1] = laterIso.split('-').map(Number)
  const [y2, m2, d2] = earlierIso.split('-').map(Number)
  const t1 = Date.UTC(y1, m1 - 1, d1)
  const t2 = Date.UTC(y2, m2 - 1, d2)
  return Math.round((t1 - t2) / 86_400_000)
}

function parseQuarantineSnapshot(label, raw) {
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || parsed.version !== 2) return null
    const entriesByKey = new Map()
    if (Array.isArray(parsed.entries)) {
      for (const e of parsed.entries) {
        if (!e || typeof e !== 'object') continue
        const file = typeof e.file === 'string' ? e.file.trim() : ''
        const testName = typeof e.testName === 'string' ? e.testName.trim() : ''
        if (!file || !testName) continue
        entriesByKey.set(`${file}\0${testName}`, {
          expires: typeof e.expires === 'string' ? e.expires.trim() : '',
          triageClass: typeof e.triageClass === 'string' ? e.triageClass.trim() : '',
        })
      }
    }
    return {
      label,
      maxQuarantinedCases: Number.isInteger(parsed.maxQuarantinedCases) ? parsed.maxQuarantinedCases : null,
      maxKernelVerdictQuarantinedCases: Number.isInteger(parsed.maxKernelVerdictQuarantinedCases)
        ? parsed.maxKernelVerdictQuarantinedCases
        : null,
      entriesByKey,
    }
  } catch {
    return null
  }
}

function readGitV2QuarantineSnapshot(ref, relPath) {
  try {
    const raw = execFileSync('git', ['show', `${ref}:${relPath}`], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return parseQuarantineSnapshot(ref, raw)
  } catch {
    // Ref or file absent in git history; ignore.
  }
  return null
}

function loadPreviousQuarantineSnapshots(absQ) {
  const snapshots = []
  if (prevQuarantineArg) {
    const absPrev = resolve(prevQuarantineArg)
    if (existsSync(absPrev)) {
      const snap = parseQuarantineSnapshot(prevQuarantineArg, readFileSync(absPrev, 'utf8'))
      if (snap) snapshots.push(snap)
    } else {
      errors.push(`Previous quarantine snapshot not found: ${prevQuarantineArg}`)
    }
    return snapshots
  }
  if (!skipGitCapCheck) {
    const relQ = relative(repoRoot, absQ).split(sep).join(posix.sep)
    for (const ref of ['HEAD', 'main']) {
      const snap = readGitV2QuarantineSnapshot(ref, relQ)
      if (snap) snapshots.push(snap)
    }
  }
  return snapshots
}

const errors = []

// 1. Discover all *.test.ts files recursively under tests/
//    Fast discovery covers top-level tests/*.test.ts plus the approved nested suites
//    tests/{sim,kernel-prop,chaos}/*.test.ts; any other nested *.test.ts must be categorized
//    in EXCLUDE_TESTS or fails the M-35 orphan-test check. tests/ui/*.test.ts is the Playwright/Chromium
//    UI tier: accounted for (never an orphan) but only executed with --ui-only / --include-ui.
const FAST_DISCOVERED_RE = /^tests\/(?:(?:sim|kernel-prop|chaos)\/)?[^/]+\.test\.ts$/
const UI_TIER_RE = /^tests\/ui\/[^/]+\.test\.ts$/
const isUiTierFile = f => UI_TIER_RE.test(f) || uiPinnedMap.has(f)
const allDiscovered = discoverTestFilesRecursive(testsDirAbs, testsDirAbs).sort()
const fastCandidateFiles = allDiscovered.filter(f => FAST_DISCOVERED_RE.test(f) && !isUiTierFile(f))
const uiCandidateFiles = allDiscovered.filter(f => isUiTierFile(f))
const unknownNestedFiles = allDiscovered.filter(f => !FAST_DISCOVERED_RE.test(f) && !isUiTierFile(f))
const discoveredSet = new Set(allDiscovered)

// 2. Validate QUARANTINE.json (schema v2: per-case entries + R3-06 hardened rules)
// Map<file, Map<testName, entry>>
const quarantinedByFile = new Map()
const seenCaseKeys = new Set()
let maxQuarantinedCases = null
let maxKernelVerdictQuarantinedCases = null
let totalQuarantinedCases = 0
let earliestExpiry = null
let kernelQuarantinedCases = 0
let kernelVerdictQuarantinedCases = 0

const backlogCheckActive = Boolean(backlogPathArg) || isDefaultTestsDir
const backlogRel = backlogPathArg || DEFAULT_STREAM_BACKLOG_REL
let backlogRows = []
if (quarantinePath && backlogCheckActive) {
  const absBacklog = resolve(repoRoot, backlogRel)
  if (!existsSync(absBacklog)) {
    errors.push(`Stream backlog file not found: ${backlogRel}`)
  } else {
    backlogRows = readStreamBacklog(absBacklog, repoRoot)
  }
}

if (quarantinePath) {
  const absQ = resolve(quarantinePath)
  if (!existsSync(absQ)) {
    errors.push(`Quarantine file not found: ${quarantinePath}`)
  } else {
    let parsed
    try {
      parsed = JSON.parse(readFileSync(absQ, 'utf8'))
    } catch (err) {
      errors.push(`Invalid JSON in ${quarantinePath}: ${err instanceof Error ? err.message : String(err)}`)
    }
    if (parsed !== undefined) {
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        errors.push(`${quarantinePath}: root must be an object { version: 2, maxQuarantinedCases, entries }`)
      } else {
        if (parsed.version !== 2) {
          errors.push(`${quarantinePath}: schema version must be 2 (per-case quarantine); whole-file v1 schema is forbidden`)
        }
        const hasV2Cap = Number.isInteger(parsed.maxQuarantinedCases) && parsed.maxQuarantinedCases >= 0
        const hasLegacyCap = Number.isInteger(parsed.maxQuarantined) && parsed.maxQuarantined >= 0
        if (hasV2Cap) {
          maxQuarantinedCases = parsed.maxQuarantinedCases
        } else if (hasLegacyCap) {
          maxQuarantinedCases = parsed.maxQuarantined
          if (parsed.version === 2) {
            errors.push(`${quarantinePath}: maxQuarantinedCases must be a non-negative integer`)
          }
        } else {
          errors.push(`${quarantinePath}: maxQuarantinedCases must be a non-negative integer`)
        }

        if (parsed.maxKernelVerdictQuarantinedCases !== undefined) {
          if (
            Number.isInteger(parsed.maxKernelVerdictQuarantinedCases) &&
            parsed.maxKernelVerdictQuarantinedCases >= 0
          ) {
            maxKernelVerdictQuarantinedCases = parsed.maxKernelVerdictQuarantinedCases
          } else {
            errors.push(`${quarantinePath}: maxKernelVerdictQuarantinedCases must be a non-negative integer`)
          }
        }

        const prevSnapshots = parsed.version === 2 ? loadPreviousQuarantineSnapshots(absQ) : []

        if (maxQuarantinedCases !== null && parsed.version === 2) {
          for (const prev of prevSnapshots) {
            if (prev.maxQuarantinedCases !== null && maxQuarantinedCases > prev.maxQuarantinedCases) {
              errors.push(
                `${quarantinePath}: quarantine cap grew (${maxQuarantinedCases} > ${prev.maxQuarantinedCases} on ${prev.label}); maxQuarantinedCases may only decrease`,
              )
              break
            }
          }
        }

        if (maxKernelVerdictQuarantinedCases !== null && parsed.version === 2) {
          for (const prev of prevSnapshots) {
            if (
              prev.maxKernelVerdictQuarantinedCases !== null &&
              maxKernelVerdictQuarantinedCases > prev.maxKernelVerdictQuarantinedCases
            ) {
              errors.push(
                `${quarantinePath}: kernel verdict quarantine cap grew (${maxKernelVerdictQuarantinedCases} > ${prev.maxKernelVerdictQuarantinedCases} on ${prev.label}); maxKernelVerdictQuarantinedCases may only decrease`,
              )
              break
            }
          }
        }

        if (!Array.isArray(parsed.entries)) {
          errors.push(`${quarantinePath}: entries must be an array`)
        } else {
          totalQuarantinedCases = parsed.entries.length
          if (maxQuarantinedCases !== null && parsed.entries.length > maxQuarantinedCases) {
            errors.push(
              `${quarantinePath}: quarantine cap exceeded (${parsed.entries.length} entries > maxQuarantinedCases=${maxQuarantinedCases}); fix or remove existing quarantined tests instead of growing the cap`,
            )
          }
          if (!isValidIsoDate(todayStr)) {
            errors.push(`Invalid --now date '${todayStr}' (expected YYYY-MM-DD)`)
          }

          for (let i = 0; i < parsed.entries.length; i += 1) {
            const e = parsed.entries[i]
            if (!e || typeof e !== 'object') {
              errors.push(`${quarantinePath}: entries[${i}] must be an object`)
              continue
            }
            const file = typeof e.file === 'string' ? e.file.trim() : ''
            const testName = typeof e.testName === 'string' ? e.testName.trim() : ''
            const assertionLocation = typeof e.assertionLocation === 'string' ? e.assertionLocation.trim() : ''
            const ownerStream = typeof e.ownerStream === 'string' ? e.ownerStream.trim() : ''
            const legacyOwner = typeof e.owner === 'string' ? e.owner.trim() : ''
            const effectiveOwner = ownerStream || legacyOwner
            const reason = typeof e.reason === 'string' ? e.reason.trim() : ''
            const expires = typeof e.expires === 'string' ? e.expires.trim() : ''
            const triageClass = typeof e.triageClass === 'string' ? e.triageClass.trim() : ''
            const assertionKind = typeof e.assertionKind === 'string' ? e.assertionKind.trim() : ''

            if (!file) {
              errors.push(`${quarantinePath}: entries[${i}].file must be a non-empty string`)
            }
            if (!testName) {
              errors.push(
                `${quarantinePath}: entries[${i}] (${file || 'unknown'}) missing required non-empty 'testName' (whole-file quarantine is forbidden)`,
              )
            }
            if (e.assertionLocation !== undefined && (typeof e.assertionLocation !== 'string' || !assertionLocation)) {
              errors.push(`${quarantinePath}: entries[${i}] (${file || 'unknown'}) invalid 'assertionLocation' (must be non-empty string if provided)`)
            }
            if (e.triageClass !== undefined && (!triageClass || !VALID_QUARANTINE_TRIAGE_CLASSES.has(triageClass))) {
              errors.push(
                `${quarantinePath}: entries[${i}] (${file || 'unknown'}) invalid 'triageClass' '${String(e.triageClass)}' (expected one of: ${[...VALID_QUARANTINE_TRIAGE_CLASSES].join(', ')})`,
              )
            }
            if (e.assertionKind !== undefined && (!assertionKind || !VALID_QUARANTINE_ASSERTION_KINDS.has(assertionKind))) {
              errors.push(
                `${quarantinePath}: entries[${i}] (${file || 'unknown'}) invalid 'assertionKind' '${String(e.assertionKind)}' (expected one of: ${[...VALID_QUARANTINE_ASSERTION_KINDS].join(', ')})`,
              )
            }
            if (!effectiveOwner) {
              errors.push(`${quarantinePath}: entries[${i}] (${file || 'unknown'}) missing required non-empty 'owner' ('ownerStream')`)
            } else if (!ownerStream && parsed.version === 2) {
              errors.push(`${quarantinePath}: entries[${i}] (${file || 'unknown'}) must use 'ownerStream' instead of legacy 'owner'`)
            }
            if (!reason) {
              errors.push(`${quarantinePath}: entries[${i}] (${file || 'unknown'}) missing required non-empty 'reason'`)
            }

            let expiresValid = false
            if (!expires || !isValidIsoDate(expires)) {
              errors.push(`${quarantinePath}: entries[${i}] (${file || 'unknown'}) invalid 'expires' date '${expires}' (expected YYYY-MM-DD)`)
            } else {
              expiresValid = true
              if (!earliestExpiry || expires < earliestExpiry) earliestExpiry = expires
              if (isValidIsoDate(todayStr) && expires < todayStr) {
                errors.push(
                  `${quarantinePath}: expired quarantine entry ${file}${testName ? ` :: ${testName}` : ''} (owner=${effectiveOwner}, expires=${expires} < today=${todayStr})`,
                )
              }
            }

            if (file && testName && expiresValid && prevSnapshots.length > 0) {
              const caseKeyForHistory = `${file}\0${testName}`
              for (const prev of prevSnapshots) {
                const prevEntry = prev.entriesByKey.get(caseKeyForHistory)
                if (prevEntry && isValidIsoDate(prevEntry.expires) && expires > prevEntry.expires) {
                  errors.push(
                    `${quarantinePath}: quarantine expiry extended for ${file} :: ${testName} (${prevEntry.expires} -> ${expires} vs ${prev.label}); quarantine expiries may never increase`,
                  )
                  break
                }
              }
            }

            if (file) {
              const absTestFile = isDefaultTestsDir ? resolve(repoRoot, file) : join(testsDirAbs, file.replace(/^tests\//, ''))
              const isTaggedKernel = existsSync(absTestFile) && readTestFileTags(absTestFile).kernel
              const isKernelOrCritical = isKernelOrCriticalTestFile(file) || isTaggedKernel

              if (isCoreGateInvariantTestFile(file)) {
                errors.push(`${quarantinePath}: core gate invariant suite ${file} cannot be quarantined`)
              } else if (isKernelOrCritical) {
                kernelQuarantinedCases += 1
                if (expiresValid && isValidIsoDate(todayStr)) {
                  const days = diffCalendarDays(expires, todayStr)
                  if (days > MAX_KERNEL_QUARANTINE_DAYS) {
                    errors.push(
                      `${quarantinePath}: kernel/critical suite ${file}${testName ? ` :: ${testName}` : ''} expires in ${days}d > max ${MAX_KERNEL_QUARANTINE_DAYS}d (expires=${expires}, today=${todayStr})`,
                    )
                  }
                }
                if (effectiveOwner && isGenericTriageOwner(effectiveOwner)) {
                  errors.push(
                    `${quarantinePath}: kernel/critical suite ${file}${testName ? ` :: ${testName}` : ''} forbids generic triage owner '${effectiveOwner}'; assign a concrete ownerStream (e.g. triage-kernel-<slug>)`,
                  )
                } else if (effectiveOwner && backlogCheckActive && !isLiveBacklogOwner(effectiveOwner, backlogRows)) {
                  errors.push(
                    `${quarantinePath}: kernel/critical suite ${file}${testName ? ` :: ${testName}` : ''} ownerStream '${effectiveOwner}' does not resolve to a live (ready/active) row in ${backlogRel}`,
                  )
                }
                if (isExplicitVerdictQuarantineEntry({ testName, assertionKind })) {
                  errors.push(
                    `${quarantinePath}: kernel/critical verdict assertion ${file}${testName ? ` :: ${testName}` : ''} cannot be quarantined; only non-verdict/prose assertions may be quarantined`,
                  )
                }
                if (backlogCheckActive && !triageClass) {
                  errors.push(
                    `${quarantinePath}: kernel/critical suite ${file}${testName ? ` :: ${testName}` : ''} missing required 'triageClass' (run scripts/triage-quarantine.ts)`,
                  )
                }
                if (isKernelVerdictTriageClass(triageClass)) {
                  kernelVerdictQuarantinedCases += 1
                  const caseKeyCheck = `${file}\0${testName}`
                  const existedPreviously = prevSnapshots.some(s => s.entriesByKey.has(caseKeyCheck))
                  if (forbidKernelVerdicts || (prevSnapshots.length > 0 && !existedPreviously)) {
                    errors.push(
                      `${quarantinePath}: kernel/critical verdict assertion ${file}${testName ? ` :: ${testName}` : ''} (triageClass=${triageClass}) cannot be quarantined; only non-verdict/prose assertions may be quarantined`,
                    )
                  }
                }
              }

              if (excludedMap.has(file)) {
                errors.push(`${quarantinePath}: ${file} is already categorized in EXCLUDE_TESTS (${excludedMap.get(file).tier}); remove from quarantine`)
              }
              if (!discoveredSet.has(file)) {
                errors.push(`${quarantinePath}: stale quarantine entry ${file} does not exist under ${testsDirArg}`)
              }

              if (testName) {
                const caseKey = `${file}\0${testName}`
                if (seenCaseKeys.has(caseKey)) {
                  errors.push(`${quarantinePath}: duplicate quarantine entry for ${file} :: ${testName}`)
                } else {
                  seenCaseKeys.add(caseKey)
                  if (!quarantinedByFile.has(file)) quarantinedByFile.set(file, new Map())
                  quarantinedByFile.get(file).set(testName, {
                    file,
                    testName,
                    assertionLocation: assertionLocation || undefined,
                    ownerStream: effectiveOwner,
                    reason,
                    expires,
                    triageClass: triageClass || undefined,
                    assertionKind: assertionKind || undefined,
                  })
                }
              }
            }
          }

          if (
            maxKernelVerdictQuarantinedCases !== null &&
            kernelVerdictQuarantinedCases > maxKernelVerdictQuarantinedCases
          ) {
            errors.push(
              `${quarantinePath}: kernel verdict quarantine cap exceeded (${kernelVerdictQuarantinedCases} > maxKernelVerdictQuarantinedCases=${maxKernelVerdictQuarantinedCases}); retire existing verdict debt instead of adding new entries`,
            )
          } else if (
            backlogCheckActive &&
            kernelVerdictQuarantinedCases > 0 &&
            maxKernelVerdictQuarantinedCases === null
          ) {
            errors.push(
              `${quarantinePath}: missing required monotone cap 'maxKernelVerdictQuarantinedCases' for ${kernelVerdictQuarantinedCases} legacy kernel verdict quarantine entries`,
            )
          }
        }
      }
    }
  }
}

// 3. Orphan-test check (M-35): every tests/**/*.test.ts must be fast-run or excluded.
//    Skipped when `--file` scopes to an explicit narrow subset of touched test files.
const orphanFiles = []
if (!onlyFilesActive) {
  for (const file of unknownNestedFiles) {
    if (!excludedMap.has(file)) {
      orphanFiles.push(file)
    }
  }
  if (orphanFiles.length > 0) {
    errors.push(
      `Orphan test file(s) not executed by fast discovery glob and not categorized in EXCLUDE_TESTS: ${orphanFiles.join(', ')}`,
    )
  }

  if (isDefaultTestsDir) {
    for (const [file, meta] of excludedMap) {
      // ui-broken rows are checked by tests/t2-ui-tier-split.test.ts (fixture repos copy this script).
      if (!discoveredSet.has(file) && meta.tier !== 'ui-broken') {
        errors.push(`Stale EXCLUDE_TESTS entry (${meta.tier}): ${file} does not exist on disk`)
      }
    }
    // Missing UI_TIER_PINNED files are tolerated here (partial fixture repos copy this script);
    // tests/t2-ui-tier-split.test.ts fails on stale pins in the real repo.
    for (const file of uiPinnedMap.keys()) {
      if (excludedMap.has(file)) {
        errors.push(`UI_TIER_PINNED entry ${file} is also categorized in EXCLUDE_TESTS; keep exactly one`)
      }
    }
  }
} else {
  for (const file of onlyFiles) {
    const absTestFile = isDefaultTestsDir ? resolve(repoRoot, file) : join(testsDirAbs, file.replace(/^tests\//, ''))
    if (!file.endsWith('.test.ts')) {
      errors.push(`Invalid --file '${file}' (must end with .test.ts)`)
    } else if (!existsSync(absTestFile)) {
      errors.push(`Requested --file does not exist: ${file}`)
    }
  }
}

// ALWAYS execute all non-excluded fast files, INCLUDING those with per-case quarantine entries!
// The UI tier selects which of the backend fast set / tests/ui set this invocation runs.
const backendRunFiles = fastCandidateFiles.filter(f => !excludedMap.has(f))
const uiRunFiles = uiCandidateFiles.filter(f => !excludedMap.has(f))
const runFiles = uiMode === 'only'
  ? uiRunFiles
  : uiMode === 'include'
    ? [...backendRunFiles, ...uiRunFiles].sort()
    : backendRunFiles
const skippedByTier = uiMode === 'only' ? backendRunFiles : uiMode === 'include' ? [] : uiRunFiles
const skippedByExclude = allDiscovered.filter(f => excludedMap.has(f))
const quarantinedFileCount = quarantinedByFile.size

// Accounting invariant: every discovered test file is either executed, excluded, or in the tier
// (backend fast vs tests/ui) this invocation did not select.
const accounted = runFiles.length + skippedByExclude.length + skippedByTier.length
if (!onlyFilesActive && accounted !== allDiscovered.length && orphanFiles.length === 0) {
  errors.push(`Test accounting mismatch: ${accounted} accounted != ${allDiscovered.length} discovered`)
}

if (errors.length > 0) {
  if (jsonOut) {
    console.log(JSON.stringify({
      ok: false,
      checkOnly,
      discovered: allDiscovered.length,
      fast: runFiles.length,
      uiMode,
      ui: uiRunFiles.length,
      excluded: skippedByExclude.length,
      quarantined: totalQuarantinedCases,
      quarantinedCases: totalQuarantinedCases,
      quarantinedFiles: quarantinedFileCount,
      kernelQuarantinedCases,
      kernelVerdictQuarantinedCases,
      maxQuarantined: maxQuarantinedCases,
      maxQuarantinedCases,
      maxKernelVerdictQuarantinedCases,
      orphans: orphanFiles,
      errors,
    }, null, 2))
  } else {
    console.error(`FAIL: fast-test validation / orphan check failed (${errors.length} error(s)):`)
    for (const err of errors) console.error(`  - ${err}`)
  }
  process.exit(1)
}

// --shard <k>/<N>: deterministic greedy longest-first packing (fast-test-batches.mjs `packShards`)
// over the checked-in timing seed only (or KOVO_FAST_TEST_BATCH_SEED), never host history, so every
// shard host computes the identical exact disjoint partition. Each shard holds floor/ceil(n/N) files
// and the ux-/fix- UI-class suites form their own evenly split stratum. Partial script copies without
// the helper fall back to the legacy alphabetical round-robin.
const PLAYWRIGHT_UI_RE = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
const skippedSelectedExcluded = onlyFilesActive ? onlyFiles.filter(f => excludedMap.has(f)) : []
const shardHelperPath = resolve(repoRoot, 'scripts/lib/fast-test-batches.mjs')
const shardHelperMod = shardActive && !onlyFilesActive && existsSync(shardHelperPath)
  ? await import(pathToFileURL(shardHelperPath).href)
  : null
function shardRunFiles() {
  const helper = shardHelperMod
  const stratumOf = f => (PLAYWRIGHT_UI_RE.test(f) ? 0 : 1)
  if (helper && typeof helper.packShards === 'function') {
    const seedPath = (process.env.FAST_TEST_BATCH_SEED || '').trim() || resolve(repoRoot, 'scripts/fast-test-timings.json')
    const expected = helper.seedExpectedMs(readTimingsFile(resolve(seedPath)))
    return helper.packShards({ files: runFiles, shardTotal, expectedMs: expected, stratumOf })[shardIndex - 1].files
  }
  console.error('WARN: scripts/lib/fast-test-batches.mjs packShards unavailable; --shard falls back to round-robin')
  return [...runFiles]
    .sort((a, b) => stratumOf(a) - stratumOf(b) || a.localeCompare(b))
    .filter((_, i) => i % shardTotal === shardIndex - 1)
}
const selectedRunFiles = onlyFilesActive
  ? onlyFiles.filter(f => !excludedMap.has(f))
  : shardActive
    ? shardRunFiles()
    : runFiles

if (checkOnly) {
  if (jsonOut) {
    console.log(JSON.stringify({
      ok: true,
      checkOnly: true,
      scoped: onlyFilesActive,
      ...(onlyFilesActive
        ? {
            selectedFiles: selectedRunFiles,
            skippedExcludedSelected: skippedSelectedExcluded,
          }
        : {}),
      discovered: allDiscovered.length,
      fast: runFiles.length,
      uiMode,
      ui: uiRunFiles.length,
      ...(shardActive
        ? {
            shard: `${shardIndex}/${shardTotal}`,
            shardIndex,
            shardTotal,
            shardFast: selectedRunFiles.length,
            shardFiles: selectedRunFiles,
          }
        : {}),
      excluded: skippedByExclude.length,
      quarantined: totalQuarantinedCases,
      quarantinedCases: totalQuarantinedCases,
      quarantinedFiles: quarantinedFileCount,
      kernelQuarantinedCases,
      kernelVerdictQuarantinedCases,
      maxQuarantined: maxQuarantinedCases,
      maxQuarantinedCases,
      maxKernelVerdictQuarantinedCases,
      earliestExpiry,
      orphans: [],
      errors: [],
    }, null, 2))
  } else {
    const qNote = quarantinePath
      ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases across ${quarantinedFileCount} files (${kernelQuarantinedCases} kernel/critical, ${kernelVerdictQuarantinedCases} legacy kernel verdict, earliest expiry ${earliestExpiry || 'n/a'})`
      : ''
    const shardNote = shardActive ? `, shard ${shardIndex}/${shardTotal}: ${selectedRunFiles.length} files` : ''
    const scopeNote = onlyFilesActive ? `, scoped: ${selectedRunFiles.length}/${onlyFiles.length} files` : ''
    const uiNote = uiMode === 'exclude'
      ? `, ${uiRunFiles.length} tests/ui not selected`
      : uiMode === 'include' ? ` incl. ${uiRunFiles.length} tests/ui` : `, ${backendRunFiles.length} backend not selected`
    console.log(
      `Fast-test inventory PASS: ${allDiscovered.length} discovered (${runFiles.length} ${uiMode === 'only' ? 'ui' : 'fast'}${uiNote}, ${skippedByExclude.length} excluded${qNote}${shardNote}${scopeNote}, 0 orphans)`,
    )
  }
  process.exit(0)
}

// LPT (longest-processing-time-first) scheduling: start the slowest suites first so long stragglers
// never land at the tail of the batch. Expected durations come from the host-side timing history
// (refreshed after every full run), then the checked-in seed `scripts/fast-test-timings.json`;
// unknown/new files are scheduled as if heavy (p90 estimate, or HEAVY_HINT_RE when no history).
const HEAVY_HINT_RE = /(?:v6-auth|v8-concurrency-12|v4-m4-surface-orchestration|ux-inventory-batch|ux-consent-sticky|ux-zero-persona-warn|ux-approval-scopes|ux-round0-stepper|r3-node-hardening|v8-seam2-docs-mock-exec|v8-phasea-overlap|ux-workflow-list|fix-project-tabs|v7-exec-throughput|gb-planner-wiring|realism-mono|product-paging|phase0-paging|contract-canary|oob-engine|crawl-paging|killswitch-nav|universal-browser-auth|bench-cred-dir|proto-pollute|probe-split|egress-admit|static-fp|fixture-timing|realistic-harness)/
const TIMINGS_SEED_PATH = resolve(repoRoot, 'scripts/fast-test-timings.json')
const timingsPath = (process.env.FAST_TEST_TIMINGS_PATH || '').trim()
const timingsDisabled = timingsPath === '0' || timingsPath === 'off'
function readTimingsFile(path) {
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'))
    const files = raw && typeof raw === 'object' && raw.files && typeof raw.files === 'object' ? raw.files : null
    if (!files) return new Map()
    return new Map(
      Object.entries(files).filter(([, ms]) => typeof ms === 'number' && Number.isFinite(ms) && ms >= 0),
    )
  } catch {
    return new Map()
  }
}
const knownTimings = readTimingsFile(TIMINGS_SEED_PATH)
if (!timingsDisabled && timingsPath) {
  for (const [file, ms] of readTimingsFile(timingsPath)) knownTimings.set(file, ms)
}
const knownMs = [...knownTimings.values()].sort((a, b) => a - b)
const unknownEstimateMs = knownMs.length > 0 ? knownMs[Math.floor(knownMs.length * 0.9)] : 0
function expectedMs(file) {
  const known = knownTimings.get(file)
  if (known !== undefined) return known
  if (knownMs.length > 0) return unknownEstimateMs
  return HEAVY_HINT_RE.test(file) ? 1 : 0
}
const orderedRunFiles = [...selectedRunFiles].sort((a, b) => expectedMs(b) - expectedMs(a) || a.localeCompare(b))
const compileCacheDir = (process.env.FAST_TEST_COMPILE_CACHE_DIR || '').trim()

// Optional 2-box pool sharding (`--pool` / `KOVO_FAST_TESTS_POOL=1`): splits discovered suites
// proportionally by live headroom across local + remote (e.g. kovo-worker-1), runs both shards
// concurrently, aggregates pass/fail counts & failing file names, and fails closed on any shard
// error. Cleanly falls back to local in CI or whenever SSH/remote node_modules are unavailable.
const poolRequested = process.env.FAST_TEST_POOL === '1' || process.env.FAST_TEST_POOL === 'true'
const isCiEnv = process.env.CI === 'true' || process.env.CI === '1'
const isPoolChild = process.env.KOVO_FAST_TESTS_POOL_CHILD === '1'
const poolExecPath = resolve(repoRoot, 'scripts/pool-exec.mjs')
const poolSchedulerPath = resolve(repoRoot, 'scripts/pool-scheduler.mjs')

function relPathInsideRepo(p) {
  if (!p) return ''
  const rel = relative(repoRoot, resolve(p)).split(sep).join(posix.sep)
  return rel && !rel.startsWith('..') && !rel.startsWith('/') ? rel : null
}

if (
  poolRequested &&
  !isCiEnv &&
  !isPoolChild &&
  !checkOnly &&
  !shardActive &&
  !onlyFilesActive &&
  orderedRunFiles.length >= 4 &&
  existsSync(poolExecPath) &&
  existsSync(poolSchedulerPath)
) {
  const relTestsDir = isDefaultTestsDir ? 'tests' : relPathInsideRepo(testsDirArg)
  const relQuarantine = quarantinePath ? relPathInsideRepo(quarantinePath) : ''
  const relBacklog = backlogPathArg ? relPathInsideRepo(backlogPathArg) : ''
  const relPrevQ = prevQuarantineArg ? relPathInsideRepo(prevQuarantineArg) : ''
  const allPathsShippable = relTestsDir !== null && relQuarantine !== null && relBacklog !== null && relPrevQ !== null

  if (allPathsShippable) {
    const poolExecMod = await import(pathToFileURL(poolExecPath).href)
    const poolSchedMod = await import(pathToFileURL(poolSchedulerPath).href)
    const target = await poolExecMod.selectFastTestsPoolTarget({ env: process.env })
    if (!target.usePool) {
      if (!jsonOut) {
        console.error(`[run-fast-tests --pool] falling back to local (${target.reason})`)
      }
    } else {
      const split = poolExecMod.planPoolShards(orderedRunFiles, {
        localHeadroom: target.localHeadroom,
        remoteHeadroom: target.remoteHeadroom,
        expectedMs,
      })
      const poolTmpRoot = process.env.TMPDIR || tmpdir()
      const shardDir = mkdtempSync(join(poolTmpRoot, 'kovo-pool-shards-'))
      const tPoolStart = Date.now()
      try {
        const localListPath = join(shardDir, 'local-files.txt')
        const remoteListPath = join(shardDir, 'remote-files.txt')
        writeFileSync(localListPath, `${split.localFiles.join('\n')}\n`)
        writeFileSync(remoteListPath, `${split.remoteFiles.join('\n')}\n`)

        const commonArgs = ['--suites-only', '--json']
        if (relQuarantine) commonArgs.push('--quarantine', relQuarantine)
        if (relBacklog) commonArgs.push('--backlog', relBacklog)
        if (relPrevQ) commonArgs.push('--prev-quarantine', relPrevQ)
        if (forbidKernelVerdicts) commonArgs.push('--forbid-kernel-verdicts')
        if (process.env.FAST_TEST_NOW) commonArgs.push('--now', process.env.FAST_TEST_NOW)
        if (!isDefaultTestsDir) commonArgs.push('--tests-dir', relTestsDir)
        if (skipGitCapCheck) commonArgs.push('--skip-git-cap-check')
        if (uiMode === 'only') commonArgs.push('--ui-only')
        else if (uiMode === 'include') commonArgs.push('--include-ui')

        if (!jsonOut) {
          const lp = Math.round(split.localShare * 100)
          const rp = Math.round(split.remoteShare * 100)
          console.log(
            `Pool 2-box sharding: ${orderedRunFiles.length} suites -> ${target.localNode.name}=${split.localFiles.length} (~${lp}%), ${target.remoteNode.name}=${split.remoteFiles.length} (~${rp}%)`,
          )
        }

        const runLocalShardList = (listFile) =>
          new Promise((res) => {
            const t0 = Date.now()
            const childEnv = { ...process.env, KOVO_FAST_TESTS_POOL_CHILD: '1', KOVO_FAST_TESTS_POOL: '0' }
            const child = spawn('bash', ['scripts/run-fast-tests.sh', ...commonArgs, '--files-from', listFile], {
              cwd: repoRoot,
              env: childEnv,
              stdio: ['ignore', 'pipe', 'pipe'],
            })
            let out = ''
            let err = ''
            child.stdout?.on('data', (c) => { out += c })
            child.stderr?.on('data', (c) => { err += c })
            child.on('error', (e) => res({ exitCode: 1, stdout: out, stderr: `${err}\n${e?.message ?? e}`, wallSec: Number(((Date.now() - t0) / 1000).toFixed(1)) }))
            child.on('close', (code) => res({ exitCode: typeof code === 'number' ? code : 1, stdout: out, stderr: err, wallSec: Number(((Date.now() - t0) / 1000).toFixed(1)) }))
          })

        const runRemoteShard = async () => {
          const t0 = Date.now()
          let out = ''
          let err = ''
          const remoteCmd = `bash scripts/run-fast-tests.sh ${commonArgs.map(poolSchedMod.shellQuote).join(' ')} --files-from "$KOVO_REMOTE_TMP/shard-files.txt"`
          const res = await poolExecMod.runPoolExec(
            {
              job: 'worker-gate',
              repoDir: repoRoot,
              remoteRepoDir: target.remoteRepoDir,
              node: target.remoteNode.name,
              caller: 'run-fast-tests-pool',
              extraFiles: [{ localPath: remoteListPath, remoteName: 'shard-files.txt' }],
              extraEnv: { KOVO_FAST_TESTS_POOL_CHILD: '1', KOVO_FAST_TESTS_POOL: '0' },
              env: process.env,
              stdout: { write: (c) => { out += String(c) } },
              stderr: { write: (c) => { err += String(c) } },
            },
            [remoteCmd],
          )
          return {
            exitCode: res.exitCode,
            fallbackLocal: Boolean(res.fallbackLocal),
            reason: res.reason,
            stdout: out,
            stderr: err,
            wallSec: Number(((Date.now() - t0) / 1000).toFixed(1)),
          }
        }

        const [localShardRes, rawRemoteShardRes] = await Promise.all([
          runLocalShardList(localListPath),
          runRemoteShard(),
        ])

        let remoteShardRes = rawRemoteShardRes
        let remoteRanLocally = false
        if (rawRemoteShardRes.fallbackLocal) {
          if (!jsonOut) {
            console.error(`[run-fast-tests --pool] remote ${target.remoteNode.name} unreachable (${rawRemoteShardRes.reason}); running remote shard locally`)
          }
          remoteShardRes = await runLocalShardList(remoteListPath)
          remoteRanLocally = true
        }

        const poolWallSec = Number(((Date.now() - tPoolStart) / 1000).toFixed(1))
        const agg = poolExecMod.aggregateFastTestShards(localShardRes, remoteShardRes, {
          expectedFiles: orderedRunFiles,
          meta: {
            localNode: target.localNode.name,
            remoteNode: remoteRanLocally ? 'local(fallback)' : target.remoteNode.name,
            localShare: split.localShare,
            remoteShare: split.remoteShare,
            localFilesCount: split.localFiles.length,
            remoteFilesCount: split.remoteFiles.length,
            localWallSec: localShardRes.wallSec,
            remoteWallSec: remoteShardRes.wallSec,
            wallSec: poolWallSec,
          },
        })

        if (jsonOut) {
          console.log(JSON.stringify({
            ok: agg.ok,
            scoped: false,
            wallSec: poolWallSec,
            discovered: allDiscovered.length,
            fast: agg.files.length,
            uiMode,
            ui: agg.files.filter(f => isUiTierFile(f.file)).length,
            passedFiles: agg.passedFiles,
            failedFiles: agg.failedFiles,
            staleEntries: agg.staleEntries,
            ledgerDrift: agg.ledgerDrift,
            flakyQuarantined: agg.flakyQuarantined,
            shardErrors: agg.shardErrors,
            excluded: skippedByExclude.length,
            quarantined: totalQuarantinedCases,
            quarantinedCases: totalQuarantinedCases,
            quarantinedFiles: quarantinedFileCount,
            kernelQuarantinedCases,
            maxQuarantined: maxQuarantinedCases,
            maxQuarantinedCases,
            totalTests: agg.totalTests,
            totalPass: agg.totalPass,
            totalFail: agg.totalFail,
            totalQuarantinedFail: agg.totalQuarantinedFail,
            totalSkip: agg.totalSkip,
            pool: agg.pool,
            files: agg.files,
          }, null, 2))
        } else {
          const qSummaryNote = quarantinePath
            ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases in ${quarantinedFileCount} files`
            : ''
          console.log(
            `\nFast-test summary [pool 2-box] (${poolWallSec}s; local=${localShardRes.wallSec}s, remote=${remoteShardRes.wallSec}s): ` +
              `${agg.passedFiles}/${orderedRunFiles.length} files passed, ${agg.failedFiles.length} failed` +
              ` (${agg.totalPass}/${agg.totalTests} cases passed, ${agg.totalFail} unlisted fail, ${agg.totalQuarantinedFail} quarantined fail, ${agg.totalSkip} skipped${qSummaryNote})`,
          )
          if (agg.failedFiles.length > 0) {
            console.log('\nFailing test files (unlisted failures):')
            for (const r of agg.failedFiles) {
              console.log(`  FAIL [${r.node}] ${r.file} (${r.fail} unlisted / ${r.tests} cases, ${r.ms}ms) — ${r.reason || ''}`)
            }
          }
          if (agg.shardErrors.length > 0) {
            console.error('\nFAIL: pool shard error(s):')
            for (const e of agg.shardErrors) console.error(`  - ${e}`)
          }
          if (agg.staleEntries.length > 0) {
            console.log(`\nStale quarantine entries (${agg.staleEntries.length}):`)
            for (const s of agg.staleEntries) console.log(`  STALE ${s.message}`)
          }
          if (agg.ledgerDrift.length > 0) {
            console.error(`\nFAIL: benchmarks/results/ drift detected (${agg.ledgerDrift.length} change(s)):`)
            for (const d of agg.ledgerDrift) console.error(`  - ${d}`)
          }
        }
        process.exit(agg.ok ? 0 : 1)
      } finally {
        rmSync(shardDir, { recursive: true, force: true })
      }
    }
  } else if (!jsonOut) {
    console.error('[run-fast-tests --pool] falling back to local (paths outside repo root)')
  }
}

// Shared-process batching (VELOCITY c). Classification uses only the checked-in seed timings (never
// host history) so the batched/isolated split is deterministic across hosts. --update-timings-seed
// forces batching off so the seed always records true per-file isolated wall times.
// Partial script copies (e.g. gate fixture repos) may lack the helper: degrade loudly to one process
// per file rather than crash.
const BATCH_REPORTER_PATH = resolve(repoRoot, 'scripts/lib/fast-test-batches.mjs')
const batchMod = existsSync(BATCH_REPORTER_PATH) ? await import(pathToFileURL(BATCH_REPORTER_PATH).href) : null
if (!batchMod && orderedRunFiles.length > 0) {
  console.error('WARN: scripts/lib/fast-test-batches.mjs not found; shared-process batching and affected-first ordering disabled (one process per file)')
}
const batchSize = !batchMod || process.env.FAST_TEST_UPDATE_TIMINGS_SEED === '1'
  ? 0
  : batchMod.resolveBatchSize(process.env.FAST_TEST_BATCH_SIZE)
// KOVO_FAST_TEST_BATCH_SEED overrides the classification seed (also enables batching for --tests-dir).
const batchSeedOverride = (process.env.FAST_TEST_BATCH_SEED || '').trim()
const seedTimings = readTimingsFile(batchSeedOverride ? resolve(batchSeedOverride) : TIMINGS_SEED_PATH)
const useSeedForBatching = isDefaultTestsDir || Boolean(batchSeedOverride)
// Non-failing seed coverage warning: unseeded files are guessed (p90 for LPT order, median for shard
// packing), so low coverage silently degrades scheduling. Refresh with --update-timings-seed.
const SEED_COVERAGE_WARN_RATIO = 0.8
if (useSeedForBatching && process.env.FAST_TEST_UPDATE_TIMINGS_SEED !== '1' && runFiles.length > 0) {
  const seeded = runFiles.filter(f => seedTimings.has(f)).length
  if (seeded / runFiles.length < SEED_COVERAGE_WARN_RATIO) {
    console.error(
      `WARN: timing seed covers ${seeded}/${runFiles.length} selected-mode files (${Math.round((100 * seeded) / runFiles.length)}% < ` +
        `${SEED_COVERAGE_WARN_RATIO * 100}%); refresh it with --update-timings-seed (scheduling only, never pass/fail)`,
    )
  }
}
// Host-side list of files that previously failed in a shared batch but passed isolated (entries
// expire after BATCH_ISOLATE_TTL_DAYS). Disabled with KOVO_FAST_TEST_TIMINGS=0 and for --tests-dir.
const BATCH_ISOLATE_TTL_DAYS = 14
const batchIsolatePath = !timingsDisabled && timingsPath && isDefaultTestsDir
  ? join(dirname(timingsPath), 'fast-test-batch-isolate.json')
  : ''
function readBatchIsolateFile(path) {
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'))
    const files = raw && typeof raw.files === 'object' && raw.files ? raw.files : {}
    return new Map(
      Object.entries(files).filter(
        ([, day]) => isValidIsoDate(day) && diffCalendarDays(todayStr, day) <= BATCH_ISOLATE_TTL_DAYS,
      ),
    )
  } catch {
    return new Map()
  }
}
const learnedIsolate = batchIsolatePath && batchSize > 0 ? readBatchIsolateFile(batchIsolatePath) : new Map()
const testFileAbs = file => (isDefaultTestsDir ? join(repoRoot, file) : join(testsDirAbs, file.replace(/^tests\//, '')))
const classByFile = new Map()
for (const f of orderedRunFiles) {
  if (isUiTierFile(f)) {
    classByFile.set(f, { mode: 'isolated', reason: 'ui-tier', envProfile: '' })
    continue
  }
  if (batchSize === 0) {
    classByFile.set(f, { mode: 'isolated', reason: 'batching-disabled', envProfile: '' })
    continue
  }
  let source = null
  try {
    source = readFileSync(testFileAbs(f), 'utf8')
  } catch {
    source = null
  }
  // Case-level quarantine: quarantined cases never isolate the whole file on their own.
  const cls = batchMod.classifyFastTestFile({
    file: f,
    source,
    quarantinedCases: quarantinedByFile.get(f)?.size ?? 0,
    seedMs: useSeedForBatching ? seedTimings.get(f) : undefined,
  })
  classByFile.set(
    f,
    cls.mode === 'batch' && learnedIsolate.has(f)
      ? { mode: 'isolated', reason: 'learned-batch-interference', envProfile: '' }
      : cls,
  )
}

// Affected-first: test files matching paths changed vs the merge base with main (plus uncommitted
// and untracked paths) jump to the front of the queue so real regressions surface first.
let affectedFiles = []
if (batchMod && process.env.FAST_TEST_AFFECTED_FIRST !== '0' && isDefaultTestsDir && orderedRunFiles.length > 1) {
  const gitLines = args => {
    try {
      return execFileSync('git', args, { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 })
        .split(/\r?\n/)
        .filter(Boolean)
    } catch {
      return []
    }
  }
  const base = (process.env.FAST_TEST_AFFECTED_BASE || 'main').trim() || 'main'
  const changed = new Set([
    ...gitLines(['diff', '--name-only', `${base}...HEAD`]),
    ...gitLines(['diff', '--name-only', 'HEAD']),
    ...gitLines(['ls-files', '--others', '--exclude-standard']),
  ])
  affectedFiles = batchMod.detectAffectedTestFiles([...changed], orderedRunFiles)
}
const affectedSet = new Set(affectedFiles)
const plannedUnits = batchMod
  ? batchMod.planFastTestUnits({
      files: orderedRunFiles,
      classOf: f => classByFile.get(f),
      expectedMs: f => (batchSeedOverride && seedTimings.has(f) ? seedTimings.get(f) : expectedMs(f)),
      batchSize,
      affected: affectedFiles,
    })
  : orderedRunFiles.map(f => ({ kind: 'isolated', files: [f], expectedMs: expectedMs(f), affected: false }))
const batchedFileCount = plannedUnits.filter(u => u.kind === 'batch').reduce((n, u) => n + u.files.length, 0)
const batchCount = plannedUnits.filter(u => u.kind === 'batch').length

// Build the SSR/client bundle once, up front, when any selected suite would otherwise lazily run
// `npm run build` itself: N UI suites racing concurrent `vite build`s into the same build/ dir
// corrupt each other's output (seen: missing <header> in fix-project-tabs on a fresh worktree).
const BUILD_ON_DEMAND_RE = /\['run', 'build'\]/
if (!existsSync(join(repoRoot, 'build/server/server.js')) || !existsSync(join(repoRoot, 'build/client'))) {
  const needsBuild = orderedRunFiles.filter(f => {
    try {
      const abs = isDefaultTestsDir ? join(repoRoot, f) : join(testsDirAbs, f.replace(/^tests\//, ''))
      return BUILD_ON_DEMAND_RE.test(readFileSync(abs, 'utf8'))
    } catch {
      return false
    }
  })
  if (needsBuild.length > 0) {
    const tBuild = Date.now()
    try {
      execFileSync('npm', ['run', 'build'], { cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'] })
      console.error(`Prebuilt build/ once for ${needsBuild.length} UI suite(s) (${Date.now() - tBuild}ms)`)
    } catch (err) {
      console.error(`WARN: up-front 'npm run build' failed (${String(err?.message || err).split('\n')[0]}); UI suites will report it`)
    }
  }
}

const qBanner = quarantinePath
  ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases in ${quarantinedFileCount} files`
  : ''
const shardBanner = shardActive ? `shard ${shardIndex}/${shardTotal}: ${selectedRunFiles.length}/` : ''
const effectiveJobs = orderedRunFiles.length > 0
  ? Math.min(uiMode === 'only' ? uiJobs : jobs, orderedRunFiles.length)
  : 1
const uiSelectedCount = orderedRunFiles.filter(f => isUiTierFile(f)).length
if (!jsonOut) {
  if (onlyFilesActive) {
    const exclNote = skippedSelectedExcluded.length > 0
      ? `, ${skippedSelectedExcluded.length} excluded (${skippedSelectedExcluded.join(', ')})`
      : ''
    console.log(
      `Scoped fast-test run: ${selectedRunFiles.length}/${onlyFiles.length} file(s) selected${exclNote} (skipped full ${runFiles.length}-suite corpus${qBanner}; concurrency=${effectiveJobs})`,
    )
  } else {
    console.log(
      `Discovered ${allDiscovered.length} test files (${shardBanner}${runFiles.length} ${uiMode === 'only' ? 'tests/ui Playwright' : 'fast zero-LLM'}` +
        `${uiMode === 'include' ? ` incl. ${uiRunFiles.length} tests/ui` : ''}, ${skippedByExclude.length} excluded, ` +
        `${skippedByTier.length} ${uiMode === 'only' ? 'backend' : 'tests/ui'} not selected${qBanner}, 0 orphans; ` +
        `concurrency=${effectiveJobs}${uiSelectedCount > 0 ? `, ui<=${uiJobs}` : ''})`,
    )
  }
  if (batchCount > 0 || affectedFiles.length > 0) {
    console.log(
      `Scheduling: ${batchedFileCount} file(s) in ${batchCount} shared batch(es) (size<=${batchSize}), ` +
        `${orderedRunFiles.length - batchedFileCount} isolated; affected-first: ${affectedFiles.length} file(s)`,
    )
  }
}

const tStart = Date.now()
const results = []
const preferredTmpRoot = process.env.TMPDIR || undefined

// Snapshot benchmarks/results (the gitignored local default ledger root of scripts/bench-ledger.ts) before fast
// tests execute so any test that leaks ledger/result files into the real checkout fails the gate immediately (R3-02).
function snapshotBenchResultsState() {
  const statusLines = []
  try {
    const out = execFileSync('git', ['status', '--porcelain', '--ignored', '-uall', '--', 'benchmarks/results'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    for (const line of out.split(/\r?\n/)) {
      const trimmed = line.trimEnd()
      if (trimmed) statusLines.push(trimmed)
    }
    statusLines.sort()
  } catch {
    // Non-git directory: fall back to filesystem inventory below.
  }

  const fileFingerprints = new Map()
  const resultsRoot = resolve(repoRoot, 'benchmarks/results')
  function walkResults(dirAbs) {
    if (!existsSync(dirAbs)) return
    const entries = readdirSync(dirAbs, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const full = join(dirAbs, entry.name)
      if (entry.isDirectory()) {
        walkResults(full)
      } else if (entry.isFile()) {
        const st = statSync(full)
        const rel = relative(repoRoot, full).split(sep).join(posix.sep)
        fileFingerprints.set(rel, `${st.size}:${Math.trunc(st.mtimeMs)}`)
      }
    }
  }
  walkResults(resultsRoot)
  return { statusLines, fileFingerprints }
}

function diffBenchResultsState(before, after) {
  const drift = []
  const beforeStatusSet = new Set(before.statusLines)
  const afterStatusSet = new Set(after.statusLines)
  for (const line of after.statusLines) {
    if (!beforeStatusSet.has(line)) drift.push(`status added: ${line}`)
  }
  for (const line of before.statusLines) {
    if (!afterStatusSet.has(line)) drift.push(`status removed: ${line}`)
  }
  const seenFiles = new Set([...before.fileFingerprints.keys(), ...after.fileFingerprints.keys()])
  for (const rel of [...seenFiles].sort()) {
    const prev = before.fileFingerprints.get(rel)
    const next = after.fileFingerprints.get(rel)
    if (prev === next) continue
    if (prev === undefined) {
      drift.push(`file created: ${rel}`)
    } else if (next === undefined) {
      drift.push(`file removed: ${rel}`)
    } else {
      drift.push(`file modified: ${rel}`)
    }
  }
  return drift
}

const benchResultsBefore = snapshotBenchResultsState()

function formatFailureDiagnostic(rawError) {
  if (!rawError) return ''
  const lines = String(rawError)
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)
    .slice(0, 3)
  if (lines.length === 0) return ''
  const joined = lines.join('\n')
  return joined.length > 300 ? `${joined.slice(0, 297)}...` : joined
}

function extractMultilineTapErrors(tapText) {
  const lines = tapText.split(/\r?\n/)
  const out = []
  let i = 0
  while (i < lines.length) {
    const resM = /^((?:    )*)not ok \d+(?: - (.*))?$/.exec(lines[i])
    if (!resM) {
      i += 1
      continue
    }
    let type = 'test'
    let failureType = ''
    let errorLines = []
    if (i + 1 < lines.length && /^(\s+)---$/.test(lines[i + 1])) {
      const yamlIndent = /^(\s+)---$/.exec(lines[i + 1])[1]
      const blockPrefix = `${yamlIndent}  `
      i += 2
      let inErrorBlock = false
      while (i < lines.length && lines[i] !== `${yamlIndent}...`) {
        const yLine = lines[i]
        if (inErrorBlock) {
          if (yLine.startsWith(blockPrefix) || yLine.trim() === '') {
            const txt = yLine.trim()
            if (txt && errorLines.length < 4) errorLines.push(txt)
            i += 1
            continue
          }
          inErrorBlock = false
        }
        if (yLine.startsWith(yamlIndent)) {
          const trimmed = yLine.slice(yamlIndent.length)
          const tm = /^type:\s*'?([^']+)'?$/.exec(trimmed)
          if (tm) type = tm[1].trim()
          const fm = /^failureType:\s*'?([^']+)'?$/.exec(trimmed)
          if (fm) failureType = fm[1].trim()
          const em = /^error:\s*(.*)$/.exec(trimmed)
          if (em) {
            const val = em[1].trim()
            if (val === '|-' || val === '|' || val === '>-' || val === '>') {
              inErrorBlock = true
            } else if (val) {
              errorLines = [val.replace(/^['"]|['"]$/g, '').trim()]
            }
          }
        }
        i += 1
      }
    }
    if (failureType !== 'subtestsFailed' && type !== 'suite') {
      out.push(formatFailureDiagnostic(errorLines.join('\n')))
    }
    i += 1
  }
  return out
}

function enrichTapFailureErrors(parsed, tapText) {
  const failing = parsed.cases.filter(c => c.status === 'fail')
  if (failing.length === 0 || failing.every(c => c.error && c.error.trim())) return
  const extracted = extractMultilineTapErrors(tapText)
  for (let i = 0; i < failing.length; i += 1) {
    if (!failing[i].error && extracted[i]) {
      failing[i].error = extracted[i]
    }
  }
}
function evaluateFileExecution(file, execRes) {
  const qMap = quarantinedByFile.get(file) || new Map()
  const { parsed, err, ms, timedOut, stderrSnippet } = execRes
  const fileTimeoutSec = Math.round((isUiTierFile(file) ? UI_FILE_TIMEOUT_MS : FILE_TIMEOUT_MS) / 1000)
  const failingCases = parsed.cases.filter(c => c.status === 'fail')
  const passingCases = parsed.cases.filter(c => c.status === 'pass')
  const skippedCases = parsed.cases.filter(c => c.status === 'skipped' || c.status === 'todo')
  const passingSet = new Set(passingCases.map(c => c.name))
  const observedSet = new Set(parsed.cases.map(c => c.name))

  const unlistedFailures = []
  const quarantinedFailures = []
  for (const c of failingCases) {
    if (qMap.has(c.name)) {
      quarantinedFailures.push(c)
    } else {
      unlistedFailures.push(c)
    }
  }

  // Catch file-level crashes, syntax errors, timeouts, or post-test unhandled rejections
  // that did not emit a matching leaf failure.
  if (err && failingCases.length === 0) {
    unlistedFailures.push({
      name: timedOut ? '<timeout>' : '<process-error>',
      status: 'fail',
      failureType: timedOut ? 'timeout' : 'processError',
      location: file,
      error: timedOut ? `TIMEOUT (>${fileTimeoutSec}s)` : stderrSnippet || `exit ${err.code ?? 1}`,
    })
  } else if (err && unlistedFailures.length === 0 && quarantinedFailures.length === 0) {
    unlistedFailures.push({
      name: '<process-error>',
      status: 'fail',
      failureType: 'processError',
      location: file,
      error: stderrSnippet || `exit ${err.code ?? 1}`,
    })
  }

  const nowPassingQuarantined = []
  const missingQuarantined = []
  for (const [testName, entry] of qMap) {
    if (passingSet.has(testName)) {
      nowPassingQuarantined.push(entry)
    } else if (!observedSet.has(testName) && !timedOut && observedSet.size > 0) {
      missingQuarantined.push(entry)
    }
  }

  let reason = ''
  if (unlistedFailures.length > 0) {
    const first = unlistedFailures[0]
    const errInline = first.error ? first.error.replace(/\s+/g, ' ').trim() : ''
    if (errInline) {
      const nameCap = Math.min(first.name.length, 90)
      const shortName = first.name.length > nameCap ? `${first.name.slice(0, nameCap - 1)}…` : first.name
      reason = `${shortName} — ${errInline}`.slice(0, 260)
    } else {
      reason = first.name.slice(0, 180)
    }
  }

  return {
    file,
    ok: unlistedFailures.length === 0,
    ms,
    timedOut,
    tests: parsed.cases.length || parsed.summary.tests,
    pass: passingCases.length,
    fail: unlistedFailures.length,
    quarantinedFail: quarantinedFailures.length,
    skipped: skippedCases.length,
    unlistedFailures,
    quarantinedFailures,
    nowPassingQuarantined,
    missingQuarantined,
    passingSet,
    reason,
  }
}

function createRunSandboxDir(rootTmpDir, prefix) {
  if (!rootTmpDir) {
    return prepareHermeticTestDir(undefined, prefix)
  }
  const resolvedRoot = resolve(rootTmpDir)
  mkdirSync(resolvedRoot, { recursive: true })
  const dir = mkdtempSync(join(resolvedRoot, prefix))
  mkdirSync(join(dir, 'd'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'ledger'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 't'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'xdg-d'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'xdg-c'), { recursive: true, mode: 0o700 })
  return dir
}

function runOneRaw(file) {
  const absFile = isDefaultTestsDir ? file : join(testsDirAbs, file.replace(/^tests\//, ''))
  const sandboxDir = createRunSandboxDir(preferredTmpRoot, 'kf-')
  const tapPath = join(sandboxDir, 'r.tap')
  const uiFile = isUiTierFile(file)
  const extraEnv = {}
  if (compileCacheDir) extraEnv.NODE_COMPILE_CACHE = compileCacheDir
  if (!uiFile && !allowBackendChromium) extraEnv.PLAYWRIGHT_BROWSERS_PATH = NO_CHROMIUM_SENTINEL
  // A runner nested inside a backend suite inherits the sentinel; UI suites must still find Chromium.
  if (uiFile && process.env.PLAYWRIGHT_BROWSERS_PATH === NO_CHROMIUM_SENTINEL) extraEnv.PLAYWRIGHT_BROWSERS_PATH = undefined
  const env = buildHermeticTestEnv(sandboxDir, { extraEnv })
  const args = buildHermeticNodeTestArgs(absFile, [
    `--test-timeout=${uiFile ? UI_TEST_TIMEOUT_MS : CASE_TEST_TIMEOUT_MS}`,
    '--test-force-exit',
    `--test-reporter-destination=${tapPath}`,
  ])
  const t0 = Date.now()
  return new Promise(res => {
    execFile(
      process.execPath,
      args,
      { env, timeout: uiFile ? UI_FILE_TIMEOUT_MS : FILE_TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const ms = Date.now() - t0
        const tapText = existsSync(tapPath) ? readFileSync(tapPath, 'utf8') : ''
        rmSync(sandboxDir, { recursive: true, force: true })
        const parsed = parseTapOutput(tapText, repoRoot)
        enrichTapFailureErrors(parsed, tapText)
        const timedOut = Boolean(err && err.killed)
        const combined = `${stderr || ''}\n${stdout || ''}`
        const errLine = combined
          .split(/\r?\n/)
          .map(l => l.trim())
          .find(l => /^(Error:|TypeError:|ReferenceError:|SyntaxError:|AssertionError|ERR_)/.test(l))
        res({
          parsed,
          err,
          ms,
          timedOut,
          stderrSnippet: (errLine || '').slice(0, 140),
        })
      },
    )
  })
}

async function runOne(file) {
  const raw = await runOneRaw(file)
  return evaluateFileExecution(file, raw)
}

// One shared `--test-isolation=none` child for a batch of pure files, with two reporters: TAP
// (canonical per-case stream) + the batch helper's JSONL top-level-result→file map.
function runBatchRaw(files, expectedTotalMs, envProfile = '') {
  const sandboxDir = createRunSandboxDir(preferredTmpRoot, 'kb-')
  const tapPath = join(sandboxDir, 'r.tap')
  const eventsPath = join(sandboxDir, 'r.jsonl')
  // Batch env flags (e.g. KOVO_ALLOW_LOCAL_LAB=1) are pinned for the whole child so scoped
  // set/restore writes in any member file are no-ops for its siblings.
  const extraEnv = { ...batchMod.batchEnvForProfile(envProfile) }
  if (compileCacheDir) extraEnv.NODE_COMPILE_CACHE = compileCacheDir
  if (!allowBackendChromium) extraEnv.PLAYWRIGHT_BROWSERS_PATH = NO_CHROMIUM_SENTINEL
  const env = buildHermeticTestEnv(sandboxDir, { extraEnv })
  const absFiles = files.map(f => resolve(testFileAbs(f)))
  const args = [
    ...buildHermeticNodeTestArgs(absFiles[0], [
      `--test-timeout=${CASE_TEST_TIMEOUT_MS}`,
      '--test-force-exit',
      `--test-reporter-destination=${tapPath}`,
      `--test-reporter=${BATCH_REPORTER_PATH}`,
      `--test-reporter-destination=${eventsPath}`,
    ]),
    ...absFiles.slice(1),
  ]
  const timeoutMs = Math.min(BATCH_TIMEOUT_CAP_MS, FILE_TIMEOUT_MS + 2 * Math.max(0, expectedTotalMs))
  const t0 = Date.now()
  return new Promise(res => {
    execFile(process.execPath, args, { env, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      const ms = Date.now() - t0
      const tapText = existsSync(tapPath) ? readFileSync(tapPath, 'utf8') : ''
      const eventsText = existsSync(eventsPath) ? readFileSync(eventsPath, 'utf8') : ''
      rmSync(sandboxDir, { recursive: true, force: true })
      res({ err, ms, timedOut: Boolean(err && err.killed), tapText, eventsText, absFiles })
    })
  })
}

// Evaluate a batch strictly: any timeout, attribution mismatch, missing file, missing quarantined
// case, unlisted failing case, or non-zero exit not fully explained by quarantined failing cases
// rejects the whole batch (callers re-run every file isolated). Case-level quarantine: a batch whose
// ONLY failures are per-case quarantined cases is accepted (exit 1 is node --test's failed-case code).
async function runBatch(unit) {
  const { files } = unit
  const raw = await runBatchRaw(files, unit.expectedMs, unit.envProfile || '')
  // Node reports realpaths in `data.file`; TMPDIR/--tests-dir/worktree paths may go through symlinks
  // (e.g. the short /tmp/kt-* bridge), so match on realpath as well as the resolved path.
  const canon = p => {
    try {
      return realpathSync(p)
    } catch {
      return resolve(p)
    }
  }
  const absToRel = new Map()
  files.forEach((f, i) => {
    absToRel.set(raw.absFiles[i], f)
    absToRel.set(canon(raw.absFiles[i]), f)
  })
  const events = batchMod.parseBatchEventsJsonl(raw.eventsText)
  const relEvents = events
    ? events.map(e => ({ ...e, file: absToRel.get(resolve(e.file || '.')) ?? absToRel.get(canon(e.file || '.')) ?? '' }))
    : null
  const culprits = relEvents ? [...new Set(relEvents.filter(e => !e.ok && e.file).map(e => e.file))] : []
  const reject = reason => ({ ok: false, reason, culprits, ms: raw.ms })
  if (raw.timedOut) return reject('timeout')
  const hasQuarantinedCases = files.some(f => quarantinedByFile.has(f))
  if (raw.err && !(raw.err.code === 1 && hasQuarantinedCases)) return reject(`exit ${raw.err.code ?? 1}`)
  if (!relEvents || relEvents.some(e => !e.file)) return reject('attribution-mismatch')
  const segments = batchMod.splitBatchTapByFile(raw.tapText, relEvents)
  if (!segments) return reject('attribution-mismatch')
  const perFile = []
  for (const f of files) {
    const seg = segments.get(f)
    if (seg === undefined) return reject(`no-results:${f}`)
    const parsed = parseTapOutput(seg, repoRoot)
    enrichTapFailureErrors(parsed, seg)
    const ms = Math.round(relEvents.filter(e => e.file === f).reduce((n, e) => n + e.durationMs, 0))
    const r = evaluateFileExecution(f, { parsed, err: null, ms, timedOut: false, stderrSnippet: '' })
    // A quarantined case that PASSED is accepted here: the stale-entry 2nd verification pass below
    // re-runs that file isolated before declaring the entry stale.
    if (!r.ok || r.missingQuarantined.length > 0) {
      return reject(`case-failure:${f}`)
    }
    r.mode = 'batch'
    perFile.push(r)
  }
  if (raw.err && !perFile.some(r => r.quarantinedFail > 0)) return reject(`exit ${raw.err.code ?? 1}`)
  return { ok: true, results: perFile, ms: raw.ms }
}

// Shared work queue of planned units. A rejected batch re-queues each of its files as an isolated
// unit at the FRONT of the queue; idle workers wait while any unit is still in flight so those
// fallback units are spread across all slots instead of serializing behind one worker.
const queue = [...plannedUnits]
const batchFallbacks = []
let inflight = 0
// tests/ui Chromium suites in flight; capped at uiJobs so --include-ui never stampedes Chromium.
let uiInflight = 0
const isUiUnit = unit => unit.files.some(f => isUiTierFile(f))
function takeUnit() {
  const idx = uiInflight < uiJobs ? 0 : queue.findIndex(u => !isUiUnit(u))
  return idx === -1 || idx >= queue.length ? undefined : queue.splice(idx, 1)[0]
}
// Units currently executing: a unit that ever ran beside another is `overlapped` (contention-flake
// retry candidates must have had a concurrent neighbour).
const runningSlots = new Set()
const idleWaiters = []
const wakeIdle = () => {
  while (idleWaiters.length > 0) idleWaiters.shift()()
}
function noteAffectedFailure(r) {
  if (jsonOut || r.ok || !affectedSet.has(r.file)) return
  console.error(`[affected-first] FAIL ${r.file} at +${((Date.now() - tStart) / 1000).toFixed(1)}s — ${r.reason}`)
}
async function worker() {
  for (;;) {
    const unit = takeUnit()
    if (!unit) {
      if (inflight === 0) return
      await new Promise(res => idleWaiters.push(res))
      continue
    }
    const uiUnit = isUiUnit(unit)
    inflight += 1
    if (uiUnit) uiInflight += 1
    const slot = { overlapped: runningSlots.size > 0 }
    for (const other of runningSlots) other.overlapped = true
    runningSlots.add(slot)
    try {
      if (unit.kind === 'batch') {
        const out = await runBatch(unit)
        if (out.ok) {
          results.push(...out.results)
        } else {
          const fallback = { files: unit.files, reason: out.reason, culprits: out.culprits, batchMs: out.ms, recovered: [] }
          batchFallbacks.push(fallback)
          queue.unshift(...unit.files.map(f => ({
            kind: 'isolated',
            files: [f],
            expectedMs: expectedMs(f),
            affected: affectedSet.has(f),
            fallbackOf: fallback,
          })))
        }
      } else {
        const r = await runOne(unit.files[0])
        r.mode = unit.fallbackOf ? 'batch-fallback' : 'isolated'
        r.overlapped = slot.overlapped
        if (unit.fallbackOf && r.ok && unit.fallbackOf.culprits.includes(r.file)) unit.fallbackOf.recovered.push(r.file)
        results.push(r)
        noteAffectedFailure(r)
      }
    } finally {
      runningSlots.delete(slot)
      inflight -= 1
      if (uiUnit) uiInflight -= 1
      wakeIdle()
    }
  }
}

await Promise.all(Array.from({ length: orderedRunFiles.length > 0 ? effectiveJobs : 0 }, worker))

// Contention-flake isolated retry: the pool has drained, so each candidate re-runs with zero
// concurrent neighbours. Pass -> FLAKY_PASS (+ flake-ledger row); fail again -> hard FAIL.
// The helper is optional (like the batch reporter): a checkout without scripts/run-fast-tests.mjs
// never retries, so every failure stays a hard FAIL and a visible WARN names the missing helper.
const FLAKE_HELPER_PATH = resolve(repoRoot, 'scripts/run-fast-tests.mjs')
const flakeMod = existsSync(FLAKE_HELPER_PATH) ? await import(pathToFileURL(FLAKE_HELPER_PATH).href) : null
const flakeRetryEnabled = flakeMod ? !flakeMod.flakeRetryDisabled({ env: process.env }) : false
const flakeRetry = flakeMod
  ? await flakeMod.runIsolatedFlakeRetries(results, {
      concurrency: effectiveJobs,
      enabled: flakeRetryEnabled,
      rerun: file => runOne(file),
    })
  : {
      concurrency: effectiveJobs,
      skipped: results.some(r => r.ok === false) ? 'helper_missing' : null,
      candidates: 0,
      flaky: [],
      failedAgain: [],
    }
for (const f of flakeRetry.flaky) {
  results[results.indexOf(f.first)] = { ...f.retry, mode: 'isolated-retry', flakyPass: true, firstRunReason: f.reason }
}
for (const f of flakeRetry.failedAgain) f.first.isolatedRetry = 'failed'
const flakeLedger = flakeRetry.flaky.length > 0
  ? flakeMod.appendFlakeLedger(
      flakeMod.flakeLedgerEntries(flakeRetry.flaky, { sha: flakeMod.resolveHeadSha({ root: repoRoot }) }),
      { path: flakeMod.flakeLedgerPath(process.env) },
    )
  : null
const flakeRetryLines = flakeMod
  ? flakeMod.formatFlakeRetrySummary(flakeRetry, flakeLedger)
  : flakeRetry.skipped === 'helper_missing'
    ? [`WARN: flake retry unavailable (${relative(repoRoot, FLAKE_HELPER_PATH)} missing); failures stay hard FAIL`]
    : []
// --json keeps stdout machine-readable; the FLAKY_PASS lines still reach the CI log on stderr.
if (jsonOut && flakeRetryLines.length > 0) console.error(flakeRetryLines.join('\n'))

// Files that failed inside a shared batch but passed alone = hidden cross-file state interference.
// Remember them host-side (scheduling only, never pass/fail) so later runs isolate them up front.
const batchInterference = batchFallbacks.flatMap(fb => fb.recovered.map(file => ({ file, batchReason: fb.reason })))
if (batchInterference.length > 0 && batchIsolatePath) {
  try {
    const learned = readBatchIsolateFile(batchIsolatePath)
    for (const { file } of batchInterference) learned.set(file, todayStr)
    mkdirSync(dirname(batchIsolatePath), { recursive: true })
    const tmpPath = `${batchIsolatePath}.tmp.${process.pid}`
    writeFileSync(tmpPath, `${JSON.stringify({ version: 1, files: Object.fromEntries([...learned].sort()) }, null, 1)}\n`)
    renameSync(tmpPath, batchIsolatePath)
  } catch {
    // Learned isolation only affects scheduling.
  }
}

// 2nd verification pass on files where any quarantined case passed on run 1,
// guarding against nondeterminism before declaring a stale quarantine entry.
const staleEntries = []
const flakyQuarantined = []

const filesWithNowPassing = results.filter(r => r.nowPassingQuarantined.length > 0)
if (filesWithNowPassing.length > 0) {
  let sIdx = 0
  const verifyJobs = Math.min(jobs, filesWithNowPassing.length)
  async function verifyWorker() {
    while (sIdx < filesWithNowPassing.length) {
      const firstRun = filesWithNowPassing[sIdx++]
      const secondRun = await runOne(firstRun.file)
      for (const entry of firstRun.nowPassingQuarantined) {
        if (secondRun.passingSet.has(entry.testName)) {
          staleEntries.push({
            file: entry.file,
            testName: entry.testName,
            ownerStream: entry.ownerStream,
            kind: 'passed_2x',
            message: `stale quarantine entry — remove: ${entry.file} :: ${entry.testName} (passed 2/2 consecutive runs; owner=${entry.ownerStream})`,
          })
        } else {
          flakyQuarantined.push({
            file: entry.file,
            testName: entry.testName,
            ownerStream: entry.ownerStream,
          })
        }
      }
      // If an unlisted failure surfaced on the 2nd verification pass, keep it visible too.
      if (!secondRun.ok && firstRun.ok) {
        const slot = results.findIndex(r => r.file === firstRun.file)
        if (slot >= 0) results[slot] = secondRun
      }
    }
  }
  await Promise.all(Array.from({ length: verifyJobs }, verifyWorker))
}

for (const r of results) {
  for (const entry of r.missingQuarantined) {
    staleEntries.push({
      file: entry.file,
      testName: entry.testName,
      ownerStream: entry.ownerStream,
      kind: 'missing_case',
      message: `stale quarantine entry — remove: ${entry.file} :: ${entry.testName} (test case not found in suite; owner=${entry.ownerStream})`,
    })
  }
}

// No SILENT flake-retry: the former "re-verify up to 3 failures in isolation and report green" pass
// (deleted in Test-Suite v2 Phase 1a) hid flakes. The contention-flake retry above is visible: every
// isolated-retry pass is printed as FLAKY_PASS, carried in --json `flakeRetry`, and appended to the
// flake ledger so hygiene-and-retro can eliminate it; serial-run and mass failures are never retried.

// Persist per-file wall times for future LPT scheduling (best effort; atomic rename so concurrent
// gate runs in sibling worktrees never observe a torn file). Only clean, non-timed-out results are
// recorded; entries for files outside this run are preserved.
if (!timingsDisabled && timingsPath && isDefaultTestsDir && results.length > 0) {
  try {
    const merged = readTimingsFile(timingsPath)
    // Drop history for test files that no longer exist (renamed/deleted suites, scratch copies).
    for (const file of [...merged.keys()]) {
      if (!existsSync(join(repoRoot, file))) merged.delete(file)
    }
    for (const r of results) {
      // In-batch times exclude process startup; keep history in isolated wall-time units.
      if (!r.timedOut && r.mode !== 'batch') merged.set(r.file, r.ms)
    }
    const sorted = Object.fromEntries([...merged.entries()].sort(([a], [b]) => a.localeCompare(b)))
    mkdirSync(dirname(timingsPath), { recursive: true })
    const tmpPath = `${timingsPath}.tmp.${process.pid}`
    writeFileSync(tmpPath, `${JSON.stringify({ version: 1, files: sorted }, null, 1)}\n`)
    renameSync(tmpPath, timingsPath)
  } catch {
    // Timing history only affects scheduling order, never pass/fail.
  }
}

// --update-timings-seed: rewrite the checked-in seed from this full run (100ms granularity keeps
// diffs small). Only complete, unsharded, unscoped runs may replace it. Entries for files outside
// this run's tier (e.g. tests/ui after a backend run) are kept while the file exists, so the backend
// and --ui-only refreshes compose; entries for deleted files are dropped.
if (process.env.FAST_TEST_UPDATE_TIMINGS_SEED === '1') {
  if (!isDefaultTestsDir || shardActive || onlyFilesActive) {
    console.error('WARN: --update-timings-seed ignored (requires a full, unsharded, unscoped run of tests/)')
  } else {
    const ranFiles = new Set(results.map(r => r.file))
    const kept = [...readTimingsFile(TIMINGS_SEED_PATH)].filter(([f]) => !ranFiles.has(f) && existsSync(join(repoRoot, f)))
    const seed = Object.fromEntries(
      [...kept, ...results.map(r => [r.file, Math.max(100, Math.round(r.ms / 100) * 100)])]
        .sort(([a], [b]) => a.localeCompare(b)),
    )
    writeFileSync(TIMINGS_SEED_PATH, `${JSON.stringify({ version: 1, files: seed }, null, 1)}\n`)
    console.error(`Updated ${relative(repoRoot, TIMINGS_SEED_PATH)} (${results.length} measured, ${kept.length} kept)`)
  }
}

results.sort((a, b) => a.file.localeCompare(b.file))
staleEntries.sort((a, b) => `${a.file}\0${a.testName}`.localeCompare(`${b.file}\0${b.testName}`))

const benchResultsAfter = snapshotBenchResultsState()
const ledgerDrift = diffBenchResultsState(benchResultsBefore, benchResultsAfter)

const wallSec = Number(((Date.now() - tStart) / 1000).toFixed(1))
const passedFiles = results.filter(r => r.ok)
const failedFiles = results.filter(r => !r.ok)
const totalTests = results.reduce((n, r) => n + r.tests, 0)
const totalPass = results.reduce((n, r) => n + r.pass, 0)
const totalUnlistedFail = results.reduce((n, r) => n + r.fail, 0)
const totalQuarantinedFail = results.reduce((n, r) => n + r.quarantinedFail, 0)
const totalSkip = results.reduce((n, r) => n + r.skipped, 0)
const overallOk = failedFiles.length === 0 && staleEntries.length === 0 && ledgerDrift.length === 0

if (jsonOut) {
  console.log(JSON.stringify({
    ok: overallOk,
    scoped: onlyFilesActive,
    ...(onlyFilesActive
      ? {
          selectedFiles: selectedRunFiles,
          skippedExcludedSelected: skippedSelectedExcluded,
        }
      : {}),
    wallSec,
    discovered: allDiscovered.length,
    fast: results.length,
    uiMode,
    ui: results.filter(r => isUiTierFile(r.file)).length,
    passedFiles: passedFiles.length,
    failedFiles: failedFiles.map(r => ({
      file: r.file,
      fail: r.fail,
      quarantinedFail: r.quarantinedFail,
      tests: r.tests,
      ms: r.ms,
      reason: r.reason,
      unlistedFailures: r.unlistedFailures.map(f => ({ name: f.name, location: f.location, error: f.error })),
    })),
    staleEntries,
    ledgerDrift,
    flakyQuarantined,
    flakeRetry: {
      enabled: flakeRetryEnabled,
      concurrency: flakeRetry.concurrency,
      skipped: flakeRetry.skipped,
      flakyPass: flakeRetry.flaky.map(f => ({ file: f.file, reason: f.reason })),
      failedAgain: flakeRetry.failedAgain.map(f => f.file),
      ledger: flakeLedger,
    },
    excluded: skippedByExclude.length,
    quarantined: totalQuarantinedCases,
    quarantinedCases: totalQuarantinedCases,
    quarantinedFiles: quarantinedFileCount,
    kernelQuarantinedCases,
    maxQuarantined: maxQuarantinedCases,
    maxQuarantinedCases,
    totalTests,
    totalPass,
    totalFail: totalUnlistedFail,
    totalQuarantinedFail,
    totalSkip,
    batching: {
      batchSize,
      batches: batchCount,
      batchedFiles: results.filter(r => r.mode === 'batch').length,
      isolatedFiles: results.filter(r => r.mode !== 'batch').length,
      plannedBatchedFiles: batchedFileCount,
      fallbacks: batchFallbacks.map(fb => ({ files: fb.files, reason: fb.reason, culprits: fb.culprits, recovered: fb.recovered })),
      interference: batchInterference,
      affectedFirst: affectedFiles,
    },
    files: results.map(r => ({ file: r.file, ms: r.ms, tests: r.tests, pass: r.pass, ok: r.ok, mode: r.mode || 'isolated' })),
  }, null, 2))
} else {
  console.log(
    `\nFast-test summary (${wallSec}s): ${passedFiles.length}/${results.length} files passed, ${failedFiles.length} failed` +
      ` (${totalPass}/${totalTests} cases passed, ${totalUnlistedFail} unlisted fail, ${totalQuarantinedFail} quarantined fail, ${totalSkip} skipped${qBanner})`,
  )
  if (batchCount > 0) {
    const ranBatched = results.filter(r => r.mode === 'batch').length
    console.log(
      `Batching: ${ranBatched} file(s) passed in ${batchCount - batchFallbacks.length}/${batchCount} shared batch(es), ` +
        `${results.length - ranBatched} ran isolated` +
        (batchFallbacks.length > 0
          ? ` (${batchFallbacks.length} batch(es) re-run file-by-file: ${batchFallbacks.map(fb => fb.reason).join('; ')})`
          : ''),
    )
  }
  if (batchInterference.length > 0) {
    console.log(
      `Note: ${batchInterference.length} file(s) failed in a shared batch but passed isolated (cross-file state ` +
        `interference; isolated on later runs): ${batchInterference.map(i => i.file).join(', ')}`,
    )
  }
  if (flakeRetryLines.length > 0) console.log(flakeRetryLines.join('\n'))
  if (flakyQuarantined.length > 0) {
    console.log(
      `Note: ${flakyQuarantined.length} quarantined case(s) passed run 1 but failed verification run 2 (kept quarantined): ` +
        flakyQuarantined.map(f => `${f.file} :: ${f.testName}`).join(', '),
    )
  }
  if (failedFiles.length > 0) {
    console.log('\nFailing test files (unlisted failures):')
    for (const r of failedFiles) {
      console.log(`  FAIL ${r.file} (${r.fail} unlisted / ${r.tests} cases, ${r.ms}ms) — ${r.reason}`)
      for (const f of r.unlistedFailures.slice(0, 5)) {
        console.log(`    - [unlisted] ${f.name}${f.location ? ` (${f.location})` : ''}`)
        const diag = formatFailureDiagnostic(f.error)
        if (diag) {
          for (const diagLine of diag.split('\n')) {
            console.log(`      ${diagLine}`)
          }
        }
      }
    }
  }
  if (staleEntries.length > 0) {
    console.log(`\nStale quarantine entries (${staleEntries.length} — remove from ${quarantinePath}):`)
    for (const s of staleEntries) {
      console.log(`  STALE ${s.message}`)
    }
  }
  if (ledgerDrift.length > 0) {
    console.error(`\nFAIL: benchmarks/results/ drift detected during fast-test run (${ledgerDrift.length} change(s)):`)
    for (const item of ledgerDrift) {
      console.error(`  - ${item}`)
    }
  }
}

if (!overallOk) {
  process.exitCode = 1
}
EOF
suite_rc=$?

if [[ $gate_fail -ne 0 || $suite_rc -ne 0 ]]; then
  if (( JSON_OUT == 0 )); then
    echo
    echo "run-fast-tests: FAIL"
  fi
  exit 1
fi

if (( JSON_OUT == 0 )); then
  echo
  echo "run-fast-tests: PASS"
fi
