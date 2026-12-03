#!/usr/bin/env bash
# Batch-boundary / pre-push deterministic regression floor (`cq-3-merge-gate`, `R2-05`).
#
# Runs (NOT per-merge worker-gate.sh — run at batch boundaries / pre-push / CI):
#   1. Golden E2E multi-hop chain suite (`tests/v8-seam1-golden-e2e.test.ts`)
#   2. Boundary contract suites (`npm run test:boundaries`)
#   3. Optional product deterministic floor (`--with-floor` / `--all-suites`): the real
#      `Execution --no-llm` path (`scripts/benchmark-realistic.ts --no-llm`) over realistic-bench
#      apps x seeds, aggregated into suite `realistic-no-llm` and diffed against a committed
#      baseline JSON (default: `benchmarks/baselines/floor.json`) or a JSONL ledger file
#      (`--baseline benchmarks/results/ledger.jsonl`; aggregates the latest VALID
#      `realistic-bench` + `deterministic-no-llm` row per app/seed).
#      Fails closed on any lost TP (confirmedCount drop or previously confirmed target with
#      `outcome === 'confirmed'` lost) or any gained FP (falsePositiveCount increase).
#      The frozen procedural `xben-25` / `held-out-saas` recall suites (`benchmark-recall.ts`)
#      were deleted in Benchmarks v2 Phase 1a; `--with-xben` / `--with-heldout-saas` now fail.
#
# Usage:
#   bash scripts/regression-floor.sh [--with-floor] [--all-suites]
#                                    [--floor-apps a,b,c] [--floor-seeds 42,1]
#                                    [--baseline <path>] [--actual-json <path>] [--out-dir <dir>]
#                                    [--skip-boundaries] [--skip-golden]
#                                    [--verifier-backend <auto|docker|local-jq>]
#                                    [--write-baseline]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WITH_FLOOR=0
FLOOR_SUITE="realistic-no-llm"
FLOOR_APPS="acme-saas,shopflow,opsportal"
FLOOR_SEEDS="42"
SKIP_BOUNDARIES=0
SKIP_GOLDEN=0
WRITE_BASELINE=0
BASELINE_PATH="benchmarks/baselines/floor.json"
ACTUAL_JSON_PATH=""
OUT_DIR="${TMPDIR:-/tmp}/kovo-regression-floor-$$"
VERIFIER_BACKEND="auto"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-floor|--all-suites) WITH_FLOOR=1; shift;;
    --with-xben|--with-heldout-saas)
      echo "$1 was removed: the procedural xben-25/held-out-saas recall suites were deleted (Benchmarks v2 Phase 1a); use --with-floor (Execution --no-llm)" >&2
      exit 2;;
    --floor-apps) FLOOR_APPS="${2:?--floor-apps requires a comma list}"; shift 2;;
    --floor-seeds) FLOOR_SEEDS="${2:?--floor-seeds requires a comma list}"; shift 2;;
    --skip-boundaries) SKIP_BOUNDARIES=1; shift;;
    --skip-golden) SKIP_GOLDEN=1; shift;;
    --write-baseline) WRITE_BASELINE=1; shift;;
    --baseline) BASELINE_PATH="${2:?--baseline requires a path}"; shift 2;;
    --actual-json) ACTUAL_JSON_PATH="${2:?--actual-json requires a path}"; shift 2;;
    --out-dir) OUT_DIR="${2:?--out-dir requires a directory}"; shift 2;;
    --verifier-backend) VERIFIER_BACKEND="${2:?--verifier-backend requires a value}"; shift 2;;
    -h|--help) sed -n '2,25p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

mkdir -p "$OUT_DIR"
fail=0
step() { printf '\n== %s\n' "$1"; }

if (( SKIP_GOLDEN == 0 )); then
  step "golden E2E (tests/v8-seam1-golden-e2e.test.ts)"
  if node --test tests/v8-seam1-golden-e2e.test.ts; then
    echo "PASS: golden E2E"
  else
    echo "FAIL: golden E2E" >&2
    fail=1
  fi
fi

if (( SKIP_BOUNDARIES == 0 )); then
  step "boundary suites (npm run test:boundaries)"
  if npm run test:boundaries; then
    echo "PASS: test:boundaries"
  else
    echo "FAIL: test:boundaries" >&2
    fail=1
  fi
fi

SUITES=()
if (( WITH_FLOOR == 1 )); then SUITES+=("$FLOOR_SUITE"); fi

if (( ${#SUITES[@]} > 0 )); then
  if (( WRITE_BASELINE == 0 )) && [[ ! -f "$BASELINE_PATH" ]]; then
    echo "FAIL: baseline JSON not found at '$BASELINE_PATH' (pass --baseline <path> or --write-baseline to initialize)." >&2
    fail=1
  else
    for suite in "${SUITES[@]}"; do
      step "deterministic floor: $suite"
      if [[ -n "$ACTUAL_JSON_PATH" ]]; then
        if [[ ! -f "$ACTUAL_JSON_PATH" ]]; then
          echo "FAIL: --actual-json file not found at '$ACTUAL_JSON_PATH'" >&2
          fail=1
          continue
        fi
        out_json="$ACTUAL_JSON_PATH"
        echo "Using precomputed $suite report -> $out_json"
      else
        out_json="$OUT_DIR/${suite}.json"
        cells_dir="$OUT_DIR/${suite}-cells"
        # Real product deterministic floor: Execution --no-llm (never the deleted procedural harness).
        if ! KOVO_ALLOW_LOCAL_LAB=1 node scripts/benchmark-realistic.ts \
             --app "$FLOOR_APPS" --seeds "$FLOOR_SEEDS" --no-llm --no-ledger \
             --verifier "$VERIFIER_BACKEND" \
             --out-dir "$cells_dir"; then
          echo "FAIL: benchmark-realistic.ts --no-llm failed for $suite" >&2
          fail=1
          continue
        fi
        # Aggregate per-cell scorecards into the floor report contract
        # ({ gitSha, targetsTotal, confirmedCount, falsePositiveCount, perTarget[] }).
        if node --input-type=module - "$cells_dir" "$out_json" "$(git rev-parse HEAD 2>/dev/null || echo unknown)" <<'EOF'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const [cellsDir, outJsonPath, gitSha] = process.argv.slice(2)
const files = readdirSync(cellsDir)
  .filter(f => /-seed\d+-[a-z-]+\.json$/.test(f) && !f.endsWith('.meta.json'))
  .sort()
if (files.length === 0) {
  console.error(`FAIL: no Execution --no-llm scorecards under ${cellsDir}`)
  process.exit(1)
}
let targetsTotal = 0
let confirmedCount = 0
let falsePositiveCount = 0
const perTarget = []
for (const f of files) {
  const card = JSON.parse(readFileSync(join(cellsDir, f), 'utf8'))
  targetsTotal += Number(card.targets ?? 0)
  confirmedCount += Number(card.confirmed ?? 0)
  falsePositiveCount += Number(card.decoyFalsePositives ?? 0) + Number(card.unmatchedFalsePositives ?? 0)
  for (const v of Array.isArray(card.vulns) ? card.vulns : []) {
    perTarget.push({ id: `${card.app}:${card.seed}:${v.siteId}`, vulnClass: v.vulnClass, isDecoy: false, outcome: v.outcome })
  }
}
writeFileSync(outJsonPath, `${JSON.stringify({ gitSha, runner: 'execution-no-llm', cells: files.length, targetsTotal, confirmedCount, falsePositiveCount, perTarget }, null, 2)}\n`)
console.log(`Completed Execution --no-llm floor: ${files.length} cell(s), confirmed=${confirmedCount}/${targetsTotal}, fp=${falsePositiveCount} -> ${outJsonPath}`)
EOF
        then :; else
          fail=1
          continue
        fi
      fi

      if (( WRITE_BASELINE == 1 )); then
        if node --input-type=module - "$BASELINE_PATH" "$suite" "$out_json" <<'EOF'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const [baselinePath, suite, outJsonPath] = process.argv.slice(2)
const actual = JSON.parse(readFileSync(outJsonPath, 'utf8'))
const baseline = existsSync(baselinePath)
  ? JSON.parse(readFileSync(baselinePath, 'utf8'))
  : { schemaVersion: 1, suites: {} }
baseline.suites = baseline.suites || {}
const rawGitSha = typeof actual.gitSha === 'string' ? actual.gitSha.trim() : ''
const confirmedIds = Array.isArray(actual.perTarget)
  ? actual.perTarget.filter(t => t && t.outcome === 'confirmed').map(t => String(t.id)).sort()
  : []
const writeReasons = []
if (!rawGitSha || rawGitSha.toLowerCase() === 'null' || rawGitSha.toLowerCase() === 'unknown') {
  writeReasons.push(`missing or null gitSha (got ${JSON.stringify(actual.gitSha ?? null)})`)
}
if (confirmedIds.length === 0) {
  writeReasons.push('empty confirmedIds (refusing to write a vacuous baseline)')
}
if (writeReasons.length > 0) {
  console.error(`FAIL [${suite}] refusing to write vacuous baseline ${baselinePath}: ${writeReasons.join('; ')}`)
  process.exit(1)
}
baseline.updatedAt = new Date().toISOString()
baseline.suites[suite] = {
  gitSha: rawGitSha,
  targetsTotal: Number(actual.targetsTotal ?? 0),
  confirmedCount: Number(actual.confirmedCount ?? 0),
  falsePositiveCount: Number(actual.falsePositiveCount ?? 0),
  confirmedIds,
}
mkdirSync(dirname(baselinePath), { recursive: true })
writeFileSync(baselinePath, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8')
console.log(`Updated baseline ${baselinePath} [${suite}]: confirmed=${baseline.suites[suite].confirmedCount}/${baseline.suites[suite].targetsTotal}, fp=${baseline.suites[suite].falsePositiveCount}`)
EOF
        then :; else
          fail=1
        fi
      else
        if node --input-type=module - "$BASELINE_PATH" "$suite" "$out_json" <<'EOF'
import { readFileSync } from 'node:fs'

const [baselinePath, suite, outJsonPath] = process.argv.slice(2)
const rawBaseline = readFileSync(baselinePath, 'utf8').trim()
const actual = JSON.parse(readFileSync(outJsonPath, 'utf8'))

let expected = null
if (baselinePath.endsWith('.jsonl')) {
  const rows = rawBaseline
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#'))
    .map(l => JSON.parse(l))
    .filter(r => r && r.status === 'VALID' && (suite === 'realistic-no-llm'
      ? r.suite === 'realistic-bench' && r.llm === 'deterministic-no-llm'
      : r.suite === suite))
  // Latest VALID row per app/seed cell (ledger rows are per cell).
  const latestByCell = new Map()
  for (const r of rows) latestByCell.set(`${r.app ?? ''}:${r.seed ?? ''}`, r)
  const latest = [...latestByCell.values()]
  if (latest.length > 0) {
    const confirmedIds = latest.flatMap(row => row.siteOutcomes && typeof row.siteOutcomes === 'object'
      ? Object.entries(row.siteOutcomes)
          .filter(([, outcome]) => outcome === 'confirmed')
          .map(([id]) => (suite === 'realistic-no-llm' ? `${row.app}:${row.seed}:${id}` : String(id)))
      : []).sort()
    expected = {
      gitSha: latest[latest.length - 1].gitSha ?? null,
      confirmedCount: latest.reduce((n, row) => n + Number(row.confirmed ?? 0), 0),
      falsePositiveCount: latest.reduce(
        (n, row) => n + Number(row.decoyFalsePositives ?? 0) + Number(row.unmatchedFalsePositives ?? 0), 0),
      confirmedIds,
    }
  }
} else {
  const baseline = JSON.parse(rawBaseline)
  expected = baseline?.suites?.[suite] ?? baseline?.[suite] ?? null
}

if (!expected || typeof expected !== 'object') {
  console.error(`FAIL: baseline ${baselinePath} has no entry for suite "${suite}"`)
  process.exit(1)
}

const baselineReasons = []
const rawGitSha = typeof expected.gitSha === 'string' ? expected.gitSha.trim() : ''
if (!rawGitSha || rawGitSha.toLowerCase() === 'null' || rawGitSha.toLowerCase() === 'unknown') {
  baselineReasons.push(`missing or null gitSha (got ${JSON.stringify(expected.gitSha ?? null)})`)
}
const expectedIds = Array.isArray(expected.confirmedIds)
  ? expected.confirmedIds.map(id => String(id).trim()).filter(Boolean)
  : []
if (expectedIds.length === 0) {
  baselineReasons.push('empty confirmedIds (vacuous lost-TP baseline is forbidden)')
}
if (baselineReasons.length > 0) {
  console.error(
    `FAIL [${suite}] refusing vacuous/unprovenanced baseline ${baselinePath}: ${baselineReasons.join('; ')} — regenerate via --write-baseline from a real run`,
  )
  process.exit(1)
}

const actualConfirmed = Number(actual.confirmedCount ?? 0)
const actualFp = Number(actual.falsePositiveCount ?? 0)
const expectedConfirmed = Number(expected.confirmedCount ?? 0)
const expectedFp = Number(expected.falsePositiveCount ?? 0)

const actualIds = new Set(
  Array.isArray(actual.perTarget)
    ? actual.perTarget.filter(t => t && t.outcome === 'confirmed').map(t => String(t.id))
    : [],
)
const lostIds = expectedIds.filter(id => !actualIds.has(id))

const reasons = []
if (actualConfirmed < expectedConfirmed) {
  reasons.push(`lost TP count: ${actualConfirmed} < baseline ${expectedConfirmed}`)
}
if (lostIds.length > 0) {
  reasons.push(`lost confirmed TP(s): ${lostIds.join(', ')}`)
}
if (actualFp > expectedFp) {
  reasons.push(`gained FP(s): ${actualFp} > baseline ${expectedFp}`)
}

if (reasons.length > 0) {
  console.error(`FAIL [${suite}] regression floor breached: ${reasons.join('; ')}`)
  process.exit(1)
}
console.log(`PASS [${suite}] regression floor: confirmed=${actualConfirmed} (baseline ${expectedConfirmed}), fp=${actualFp} (baseline ${expectedFp})`)
EOF
        then :; else
          fail=1
        fi
      fi
    done
  fi
fi

printf '\nregression-floor: %s\n' "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)"
exit "$fail"
