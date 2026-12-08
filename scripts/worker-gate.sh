#!/usr/bin/env bash
# Mandatory pre-handoff behavioral merge gate (`cq-3-merge-gate`).
# Fast (<60s): typecheck (seeded incremental `tsc`) + v8 contamination lint +
# production-dependency reachability (`check-prod-deps.ts`, `npm ci --omit=dev`) +
# fast static AST boundary check (`check-boundaries-fast.ts`, WS-20 RegExp/egress) +
# contract-change trailer lint + wiring invariants + quarantine/orphan check +
# all non-quarantined fast unit suites in parallel + optional targeted slice.
#
# Narrow-diff scoping (fail-closed):
#   - Only activates when `KOVO_GATE_FULL != 1`, `--full` was NOT passed, a valid
#     non-empty changed-file list is resolved against base (`KOVO_GATE_BASE_REF` /
#     `KOVO_CONTRACT_BASE` / merge-base against `main`), and ZERO files touch
#     `src/`, `scripts/`, `worker/`, `benchmarks/`, `public/`, `tsconfig*.json`,
#     `package*.json`, `tests/parity/`, `.githooks/`, confirmation-kernel files,
#     or non-`*.test.ts` helpers/fixtures under `tests/`.
#   - Pure non-code diffs (e.g. `.github/**`, `docs/**`, `plans/**`, `.agents/**`,
#     `.opencode/**`, and `**/*.md` outside the denied roots above — so `src/skills/*.md`
#     prompt skills always gate FULL) skip `tsc`, `vite build`, and the fast-suite corpus
#     while still enforcing all fast static & trailer guards (`check-unwired.ts` still runs
#     whenever `ARCHITECTURE.md` changed). Only "doc-pinned" suites — top-level
#     `tests/*.test.ts` that read a touched doc by path — run, scoped and without `tsc`.
#   - Test-only diffs (top-level `tests/*.test.ts` + optional non-code files) run
#     seeded incremental `tsc` and ONLY the touched `tests/*.test.ts` file(s).
#   - Any code/config/helper change or undetermined/empty diff fails closed to FULL.
#   - Opt-in graph scoping (`--scope=graph` / `KOVO_GATE_GRAPH_SCOPE=1`; default OFF until the nightly
#     escape audit proves zero missed failures): a diff that would fail closed to FULL only because of
#     the changed PATHS (e.g. a non-kernel `src/**` edit) is re-planned by `scripts/lib/test-impact.ts`
#     (mode=graph): tsc + check-unwired + the T1 kernel spine + cassette replay + every fast suite in the
#     transitive reverse-import closure of the change. It still fails closed to FULL for kernel/storage/
#     boundary/execution.ts/scripts/config/QUARANTINE/.github paths, graph errors, or a >40% closure.
#
# Usage:
#   scripts/worker-gate.sh [--app <app> --class <class> [--seed N] [--split dev|heldout]]
#   scripts/worker-gate.sh --full        # forces full gate + additionally runs reverify-v5.sh --full
#   scripts/worker-gate.sh --print-plan  # print resolved narrow/full scope plan JSON and exit 0
#   scripts/worker-gate.sh --print-static-checks  # print the static-check spec TSV and exit 0
#   scripts/worker-gate.sh --print-parallelism    # print the resolved CPU/RAM/job/heap plan JSON and exit 0
#   scripts/worker-gate.sh --preflight   # worker pre-handoff mode (<=15s): every static/AST/size/
#                                        # contract/verdict-flip/fix-provenance/unwired check +
#                                        # incremental tsc; NO fast suites, NO vite build. Never
#                                        # authoritative: merge-stream.sh always runs the full gate.
#   KOVO_GATE_FULL=1 scripts/worker-gate.sh  # forces full fast gate (disables narrow scoping)
#   scripts/worker-gate.sh --shard <k>/<n>   # gate shard: fast-test shard k/n (static/tsc/unwired only on k=1)
#   scripts/worker-gate.sh --sharded-nodes   # 2-node sharded gate (KOVO_GATE_SHARD_NODES=2, remote-sharded-gate.mjs)
#   scripts/worker-gate.sh --scope=graph     # opt-in reverse-import-graph scoping (KOVO_GATE_GRAPH_SCOPE=1)
#
# Fail-fast (full mode): static checks, tsc, and check-unwired run concurrently with the fast
# suites, each in its own process group. The instant any of them fails, the fast-suite process
# group is killed; sibling static checks get KOVO_GATE_FAILFAST_GRACE_S (default 8s) to finish so
# every static failure is printed, then any still-running check is killed and reported ABORTED.
#
# Resource-aware parallelism (`--print-parallelism` dumps the resolved plan JSON and exits 0): every
# phase above still runs concurrently. On low-CPU hosts (`nproc <= 4`) or under `CI=true|1`, the fast
# suites default to clamp(cpus - max(1, cpus/4), 2, 24) jobs (and <= 1 job per ~1.5 GiB RAM) unless
# KOVO_FAST_TEST_JOBS is set, so tsc + static checks + the suites never starve 2-vCPU runners. The typecheck gets a V8 heap of
# clamp(60% RAM, 4096, 8192) MB unless NODE_OPTIONS already sets --max-old-space-size: a default ~2 GB
# heap OOM-crashes tsc on this repo, which looked like a type error. Overrides: KOVO_GATE_CPUS,
# KOVO_GATE_MEM_MB, KOVO_TSC_HEAP_MB.
#
# Phase report: every phase (each static check, typecheck, unwired, prod-deps, fast suites, slice, full
# gate) gets a row in the final `== phase summary` table (status + wall-clock seconds). On failure the
# gate prints `worker-gate: FAILED_PHASES=<label>; ...` plus the last lines of each failing phase's
# log right before the final `worker-gate: PASS|FAIL (Ns)` line.
#
# Gate slice: outside CI (and not --preflight/--print-*), the gate re-execs ONCE inside a systemd user scope in
# `kovo-gates.slice` (node-role caps from scripts/lib/worker-memcap.mjs; sentinel KOVO_GATE_SLICED=1 opts out).
# No usable `systemd-run --user` -> one `gate slice unavailable (<reason>); running unsliced` stderr line.
#
# A branch must not be handed off unless this exits 0.
set -uo pipefail

# Scratch (GATE_LOG_DIR, tsx /tmp/tsx-*, test mkdtemp dirs) lives on $HOME, never the inode-capped /tmp
# tmpfs (parallel worktree/test runs exhausted its 1M inodes -> ENOSPC). Mirrors scripts/lib/kovo-tmpdir.mjs.
KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"
mkdir -p "$KOVO_TMPDIR" || { echo "worker-gate: cannot create KOVO_TMPDIR=$KOVO_TMPDIR" >&2; exit 2; }
TMPDIR="$KOVO_TMPDIR"
export KOVO_TMPDIR TMPDIR

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
FULL=0
FORCE_FULL_SCOPE="${KOVO_GATE_FULL:-0}"
PRINT_PLAN=0
PRINT_STATIC_CHECKS=0
PRINT_PARALLELISM=0
PREFLIGHT=0
GRAPH_SCOPE="${KOVO_GATE_GRAPH_SCOPE:-0}"
SLICE_ARGS=()
GATE_SHARD=""
SHARD_NODES="${KOVO_GATE_SHARD_NODES:-0}"
ORIG_ARGS=("$@")
GATE_SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) FULL=1; FORCE_FULL_SCOPE=1; shift;;
    --preflight) PREFLIGHT=1; shift;;
    --print-plan) PRINT_PLAN=1; shift;;
    --scope=graph) GRAPH_SCOPE=1; shift;;
    --scope) [[ "${2:-}" == "graph" ]] || { echo "worker-gate: --scope only supports 'graph'" >&2; exit 2; }; GRAPH_SCOPE=1; shift 2;;
    --app|--class|--seed|--split) SLICE_ARGS+=("$1" "${2:?}"); shift 2;;
    --print-static-checks) PRINT_STATIC_CHECKS=1; shift;;
    --print-parallelism) PRINT_PARALLELISM=1; shift;;
    --shard) GATE_SHARD="${2:?--shard requires <k>/<n>}"; shift 2;;
    --sharded-nodes) SHARD_NODES=2; shift;;
    -h|--help) sed -n '2,/^set -uo pipefail/p' "$0" | sed '$d'; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if (( PREFLIGHT == 1 )) && (( FULL == 1 || ${#SLICE_ARGS[@]} > 0 )); then
  echo "worker-gate: --preflight cannot be combined with --full or a targeted slice" >&2
  exit 2
fi
SHARD_K=1
if [[ -n "$GATE_SHARD" ]]; then
  [[ "$GATE_SHARD" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] && (( BASH_REMATCH[1] <= BASH_REMATCH[2] )) \
    && (( PREFLIGHT == 0 && FULL == 0 && ${#SLICE_ARGS[@]} == 0 )) \
    || { echo "worker-gate: --shard needs <k>/<n> (1 <= k <= n) and no --preflight/--full/slice" >&2; exit 2; }
  SHARD_K="${BASH_REMATCH[1]}"
fi

cd "$ROOT"

# Static/AST/trailer check registry: the single authoritative list (`label<TAB>node<TAB>script<TAB>args`).
# `static_check` only declares; `static_checks_launch` (below) executes the whole list in one
# `scripts/run-static-checks.ts` process. `--print-static-checks` dumps it for the standalone runner.
STATIC_LABELS=()
STATIC_SPECS=()
PROD_DEPS_LABEL="production dependency reachability (npm ci --omit=dev)"
PROD_DEPS_CMD=(node scripts/check-prod-deps.ts)
static_check() {
  local label="$1"; shift
  local IFS=$'\t'
  STATIC_LABELS+=("$label")
  STATIC_SPECS+=("${label}"$'\t'"$*")
}
static_checks_declare() {
  static_check "v8 anti-contamination lint" node scripts/check-v8-contamination.ts
  static_check "fixture-contamination ratchet lint" node scripts/check-fixture-contamination.ts
  static_check "direct DB writes ratchet" node scripts/check-direct-db-writes.ts
  static_check "run-scoped state ratchet" node scripts/check-run-scoped-state.ts
  static_check "clone & safety-primitive dedup ratchet" node scripts/check-clones.ts
  static_check "function growth & file size baseline ratchet" node scripts/check-function-growth.ts --baseline
  static_check "test-shape source-text regex ratchet" node scripts/check-test-shape.ts
  static_check "security-optional & test-seam boundary ratchet" node scripts/check-security-optional.ts
  static_check "empty-catch lifecycle settlement ratchet" node scripts/check-empty-catch.ts
  static_check "exhaustive union switch lint" node scripts/check-exhaustive.ts
  static_check "kernel purity ratchet (strict verdict-core)" node scripts/check-kernel-purity.ts --strict-verdict-core
  static_check "layer boundary DAG ratchet" node scripts/check-layer-boundaries.ts
  static_check "fast static AST boundary check (WS-20 RegExp/egress)" node scripts/check-boundaries-fast.ts
  static_check "v9 no prose-regex & RegExp ratchet" node scripts/check-no-prose-regex.ts
  # Semantic-regex / semantic-wordlist ban + per-file downward-only ratchet + identifier tombstones (<1.5s,
  # parser-only over src/server). Exports main() (in-process runner). Registered only when the tree ships the
  # ratchet (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-no-semantic-regex.ts && -f scripts/semantic-regex-ratchet.json ]]; then
    static_check "semantic-regex & wordlist ban (monotonic ratchet, tombstones)" node scripts/check-no-semantic-regex.ts
  fi
  # C8-S4 operation-identity guard (<1s, parser-only): dedup/fingerprint/trace-proof keys flow through
  # mintOperationKey, never a raw `METHOD path` string. Exports main() (in-process runner). Registered only
  # when the tree ships the operation-key primitive (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-operation-identity.ts && -f src/server/protocol/operation-key.ts ]]; then
    static_check "operation-identity guard (canonical opkey for dedup/fingerprint/trace-proof)" node scripts/check-operation-identity.ts
  fi
  # Zero-arbitrary-caps AST guard (Council 7, <2s, parser-only over src/server minus kernel/tests): literal
  # `.slice(0, N)` / `.splice(N)` draws, MAX_/DEFAULT_/_CAP/topN count constants outside run-safety-budgets.ts,
  # literal-limit / unpaged store reads, and engine/discovery word-list regexes, under a per-file down-only
  # ratchet (scripts/arbitrary-caps-baseline.json). Exports main() (in-process runner). Registered whenever the
  # script exists — a deleted baseline must exit 2, never skip. With KOVO_GATE_BASE_REF set, the committed baseline
  # must also stay <= the base ref's baseline (a branch cannot raise its own allowance).
  if [[ -f scripts/check-no-arbitrary-caps.ts ]]; then
    static_check "no-arbitrary-caps AST guard (monotone per-file ratchet)" node scripts/check-no-arbitrary-caps.ts
  fi
  # Council #31 nominal-brand anti-cast AST gate (parser-only, shared parse cache): brands from src/shared/brands.ts
  # are produced only in their scripts/brand-registry.json ownerFile (7 cast-escape vectors + down-only as-any /
  # as-unknown-as ratchet in scripts/brand-casts-baseline.json). Exports main(). Registered only when the tree
  # ships the registry (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-brand-casts.ts && -f scripts/brand-registry.json ]]; then
    static_check "nominal brand anti-cast AST gate (7 vectors + escape-cast ratchet)" node scripts/check-brand-casts.ts
  fi
  # C29-LATENCY S6 single-source turn-budget AST check (<100ms, parser-only over src/server/engine): the swarm turn
  # ceiling resolves only through resolveSwarmGlobalTurnCeiling (no primitive calls elsewhere, one option-bag key
  # set incl. maxDurationMs, no ad-hoc maxGlobalTurns/maxTotalTurns). Exports main(). Registered only when the tree
  # ships the canonical resolver file (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-budget-single-source.ts && -f src/server/engine/option7-coordinator.ts ]]; then
    static_check "single-source turn-budget resolver AST check" node scripts/check-budget-single-source.ts
  fi
  static_check "extension footprint schema check" node scripts/check-extension-footprint.ts --self-check
  # Bug-museum test-signal canary (~2s): injects each escaped-class fault into a scratch tree and
  # requires the finding ledger to flag its expected row (kill rate must stay N/N; baseline green).
  # Exports main() (in-process runner); it spawns ledger children itself. Registered only when the tree
  # ships the ledger runner (synthetic fixture mini-repos copy worker-gate.sh without tests/scenarios/).
  if [[ -f scripts/check-test-signal.ts && -f tests/scenarios/run-ledger.ts ]]; then
    static_check "bug-museum test-signal canary (finding ledger kill rate)" node scripts/check-test-signal.ts
  fi
  # Confirmation-kernel structural ratchet (<1s, hermetic): line length, file bytes, and duplicated
  # is2xx / denied-status helper counts over scripts/kernel-manifest.json never exceed
  # scripts/kernel-guards-baseline.json.
  # Exports main() (in-process runner). Registered only when the tree ships the baseline (synthetic fixture
  # mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-kernel-guards.ts && -f scripts/kernel-guards-baseline.json ]]; then
    static_check "kernel structural guards ratchet (line length, bytes, helper dedup)" node scripts/check-kernel-guards.ts
  fi
  # C8-S1 raw HTTP status-literal scan over kernel-manifest files (<0.5s, TS-AST): reports remaining raw
  # status heuristics that should fold through TypedOutcome; fails closed on an unreadable manifest.
  # Exports main() (in-process runner). Registered only when the tree ships the kernel manifest (synthetic
  # fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-status-literals.ts && -f scripts/kernel-manifest.json ]]; then
    static_check "kernel raw HTTP status-literal scan (TypedOutcome migration)" node scripts/check-status-literals.ts
  fi
  # AGENTS.md hard 22 KB cap (<1ms): agy truncates AGENTS.md near ~24 KB, silently dropping its bottom
  # sections. Exports main() (in-process runner). Registered only when the tree ships AGENTS.md.
  if [[ -f scripts/check-agents-md-size.ts && -f AGENTS.md ]]; then
    static_check "AGENTS.md 22 KB size cap" node scripts/check-agents-md-size.ts
  fi
  # C8-S6 (<100ms): matrix-sweep actors resolve only through the N-tenant x M-role PrincipalTopologyGraph — no
  # tenant-label literals/preferences, no role-literal actor picks, no local victim resolvers. Exports main().
  # Registered only when the tree ships the topology module (synthetic fixture mini-repos copy worker-gate.sh
  # without it).
  if [[ -f scripts/check-principal-topology.ts && -f src/server/engine/principal-topology.ts ]]; then
    static_check "principal-topology guard (no 2-tenant singleton resolver)" node scripts/check-principal-topology.ts
  fi
  # Plan L3 S5 / M4 seam-reachability guard (<1.5s, parser-only): zero NEW pipeline feature flags (down-only
  # ratchet in scripts/pipeline-flags-baseline.json), every executeInvestigatorAction tool has an OPTION7_PI_TOOLS
  # schema, prove_hypothesis stays wired (schema + dispatch + prompt), no new orphan/phantom skills. Exports main().
  # Registered only when the tree ships the baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-seam-reachability.ts && -f scripts/pipeline-flags-baseline.json ]]; then
    static_check "seam reachability + zero-new-pipeline-flags ratchet" node scripts/check-seam-reachability.ts
  fi
  # C15-1E architecture anti-entropy ratchets (<0.5s, one text pass + 3-file AST over src/server): monotone
  # down-only per-key counts for G2 composition-root constructions, G3 optional DI-bag fields, G4 duplicate
  # tool-name sets, G5 process.env reads / `= process.env` defaults, G7 >=300-char packed lines and engine
  # effective lines (max(lines, ceil(bytes/100))). Exports main(). Registered only when the tree ships the
  # baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-architecture-ratchets.ts && -f scripts/architecture-ratchets-baseline.json ]]; then
    static_check "architecture anti-entropy ratchets (G2/G3/G4/G5/G7 monotone)" node scripts/check-architecture-ratchets.ts
  fi
  # C31 W0 scoped strict typecheck (~2s warm / ~8s cold, incremental .kovo/tsc-strict.tsbuildinfo): zero
  # worker/analyzers leak into the tsconfig.strict.json program + down-only per-file diagnostic ratchet.
  # Registered only when the tree ships the config and baseline (synthetic fixture mini-repos lack them).
  if [[ -f scripts/check-strict-scope.ts && -f tsconfig.strict.json && -f scripts/strict-scope-baseline.json ]]; then
    static_check "scoped strict typecheck ratchet (no worker/analyzers leak)" node scripts/check-strict-scope.ts
  fi
  # OXFMT-SETUP step 1 changed-files formatter gate (<0.5s): new + already-canonical changed files must be
  # oxfmt-canonical; legacy files only fail on NEW >140-char packed lines; kernel files are skipped. Exports
  # main(). Registered only when the tree ships the script, config and binary (synthetic fixture mini-repos
  # copy worker-gate.sh without them). No explicit base -> the script's main/origin/main/HEAD~1 fallback.
  if [[ -f scripts/check-oxfmt-changed.mjs && -f .oxfmtrc.json && -x node_modules/.bin/oxfmt ]]; then
    local fmt_base="${KOVO_GATE_BASE_REF:-${KOVO_CONTRACT_BASE:-}}"
    if [[ -n "$fmt_base" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$fmt_base"
    else
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs
    fi
  fi
  # Every static bare-package import reachable at runtime (scripts/serve.ts closure + src/server/**, plus
  # bundler externals in build/server/** whenever it exists, e.g. on merge-stream's merged tree) must
  # survive `npm ci --omit=dev` (v0.0.3 container boot crash: ERR_MODULE_NOT_FOUND 'typescript').
  # While a background `vite build` is in flight (PREBUILD_BG=1) it is NOT dropped: it is pulled out of
  # the shared runner and launched on its own the moment the build finishes (see `prebuild_harvest`).
  if (( ${PREBUILD_BG:-0} == 0 )); then
    static_check "$PROD_DEPS_LABEL" "${PROD_DEPS_CMD[@]}"
  fi
  local contract_base="${KOVO_CONTRACT_BASE:-${KOVO_GATE_BASE_REF:-}}"
  if [[ -n "$contract_base" ]]; then
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts --base "$contract_base"
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts --base "$contract_base"
    static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base "$contract_base"
  else
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts
    if [[ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" != "main" ]] && git rev-parse --verify main^{commit} >/dev/null 2>&1; then
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base main
    else
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --head
    fi
  fi
}
# Resource-aware parallelism plan (low-CPU / CI guard + tsc heap); see the header.
gate_parallelism_plan() {
  local cpus="${KOVO_GATE_CPUS:-}" mem="${KOVO_GATE_MEM_MB:-}" heap="${KOVO_TSC_HEAP_MB:-}" mem_jobs reserve
  if ! [[ "$cpus" =~ ^[1-9][0-9]*$ ]]; then
    cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    [[ "$cpus" =~ ^[1-9][0-9]*$ ]] || cpus=4
  fi
  if ! [[ "$mem" =~ ^[1-9][0-9]*$ ]]; then
    mem="$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo 2>/dev/null | head -1)"
    if [[ "$mem" =~ ^[0-9]+$ ]]; then mem=$(( mem / 1024 )); else mem=8192; fi
    (( mem > 0 )) || mem=8192
  fi
  GATE_CPUS="$cpus"
  GATE_MEM_MB="$mem"
  GATE_CI=0
  [[ "${CI:-}" =~ ^(1|true|TRUE)$ ]] && GATE_CI=1
  GATE_LOW_CPU=0
  (( cpus <= 4 || GATE_CI == 1 )) && GATE_LOW_CPU=1
  if [[ -n "${KOVO_FAST_TEST_JOBS:-}" ]]; then
    GATE_FAST_JOBS="$KOVO_FAST_TEST_JOBS"
    GATE_FAST_JOBS_SOURCE="env"
  elif (( GATE_LOW_CPU == 1 )) || [[ "${KOVO_POOL_REMOTE:-0}" == "1" && "${KOVO_POOL_JOB_KIND:-}" == *-gate ]]; then
    # Gate leased on a headless pool node (pool-exec env): min(24, cpus - 4), still <= 1 job / 1.5 GiB.
    reserve=$(( cpus / 4 )); (( GATE_LOW_CPU == 1 )) || reserve=4
    (( reserve >= 1 )) || reserve=1
    GATE_FAST_JOBS=$(( cpus - reserve ))
    (( GATE_FAST_JOBS >= 2 )) || GATE_FAST_JOBS=2
    (( GATE_FAST_JOBS <= 24 )) || GATE_FAST_JOBS=24
    mem_jobs=$(( mem / 1536 ))
    (( mem_jobs >= 1 )) || mem_jobs=1
    (( GATE_FAST_JOBS <= mem_jobs )) || GATE_FAST_JOBS="$mem_jobs"
    GATE_FAST_JOBS_SOURCE="low-cpu-guard"; (( GATE_LOW_CPU == 1 )) || GATE_FAST_JOBS_SOURCE="headless-pool-node"
  else
    GATE_FAST_JOBS=""
    GATE_FAST_JOBS_SOURCE="run-fast-tests-default"
  fi
  if [[ "${NODE_OPTIONS:-}" == *--max-old-space-size* ]]; then
    GATE_TSC_HEAP_MB=""
    GATE_TSC_HEAP_SOURCE="NODE_OPTIONS"
  elif [[ "$heap" =~ ^[1-9][0-9]*$ ]]; then
    GATE_TSC_HEAP_MB="$heap"
    GATE_TSC_HEAP_SOURCE="env"
  else
    heap=$(( mem * 6 / 10 ))
    (( heap >= 4096 )) || heap=4096
    (( heap <= 8192 )) || heap=8192
    GATE_TSC_HEAP_MB="$heap"
    GATE_TSC_HEAP_SOURCE="auto"
  fi
}
gate_parallelism_plan
if (( PRINT_PARALLELISM == 1 )); then
  printf '{"cpus":%s,"memMb":%s,"ci":%s,"lowCpu":%s,"fastTestJobs":%s,"fastTestJobsSource":"%s","tscHeapMb":%s,"tscHeapSource":"%s"}\n' \
    "$GATE_CPUS" "$GATE_MEM_MB" "$([[ $GATE_CI -eq 1 ]] && echo true || echo false)" \
    "$([[ $GATE_LOW_CPU -eq 1 ]] && echo true || echo false)" \
    "$([[ "$GATE_FAST_JOBS" =~ ^[0-9]+$ ]] && echo "$GATE_FAST_JOBS" || echo null)" "$GATE_FAST_JOBS_SOURCE" \
    "${GATE_TSC_HEAP_MB:-null}" "$GATE_TSC_HEAP_SOURCE"
  exit 0
fi
# Re-exec once in kovo-gates.slice (scope mode exec()s, so the gate's exit code propagates unchanged).
if (( PRINT_PLAN == 0 && PREFLIGHT == 0 && PRINT_STATIC_CHECKS == 0 )) && [[ "${KOVO_GATE_SLICED:-0}" != "1" && -z "${CI:-}" ]]; then
  GATE_SLICE_OUT="$(node scripts/lib/worker-memcap.mjs gate-slice-argv)" && mapfile -t GATE_SLICE_ARGV <<<"$GATE_SLICE_OUT" \
    && exec systemd-run --user --scope --quiet --collect "${GATE_SLICE_ARGV[@]}" -- \
      env KOVO_GATE_SLICED=1 bash "$GATE_SELF" "${ORIG_ARGS[@]}"
  echo "worker-gate: gate slice unavailable (${GATE_SLICE_OUT:-probe failed}); running unsliced" >&2
fi
[[ "$GATE_FAST_JOBS_SOURCE" =~ ^(low-cpu-guard|headless-pool-node)$ ]] && export KOVO_FAST_TEST_JOBS="$GATE_FAST_JOBS"

if (( PRINT_STATIC_CHECKS == 1 )); then
  static_checks_declare
  printf '%s\n' "${STATIC_SPECS[@]}"
  exit 0
fi
# 2-node sharded gate: hand the whole run to the orchestrator (it re-invokes this script per shard with
# KOVO_GATE_SHARD_CHILD=1, or once unsharded when fewer than 2 pool nodes are eligible).
if [[ "$SHARD_NODES" == "2" && -z "$GATE_SHARD" && "${KOVO_GATE_SHARD_CHILD:-0}" != "1" && -f scripts/lib/remote-sharded-gate.mjs ]] \
  && (( PRINT_PLAN == 0 && PREFLIGHT == 0 && FULL == 0 && ${#SLICE_ARGS[@]} == 0 )); then
  exec node scripts/lib/remote-sharded-gate.mjs "${ORIG_ARGS[@]}"
fi

# Guard the coordinator's primary checkout on main: a subagent writing here instead of its worktree
# corrupts production runs (seen: a TS parameter property broke `Execution --no-llm`).
# Primary checkouts have a `.git` directory; linked worktrees have a `.git` file.
if [[ "$PRINT_PLAN" -eq 0 && -d "$ROOT/.git" && "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" == "main" ]]; then
  if [[ "${WORKER_GATE_ALLOW_DIRTY_MAIN:-0}" != "1" && -n "$(git status --porcelain -uno 2>/dev/null | head -1)" ]]; then
    echo "FAIL: main checkout has uncommitted tracked changes; subagents must work in their worktrees (coordinator override: WORKER_GATE_ALLOW_DIRTY_MAIN=1)." >&2
    git status --porcelain -uno | head -5 >&2
    exit 1
  fi
fi

# Classify the diff (fail-closed) to decide full vs narrow scoping.
SCOPE_PLAN_JSON="$(
  ROOT_DIR="$ROOT" \
  FORCE_FULL_SCOPE="$FORCE_FULL_SCOPE" \
  SLICE_COUNT="${#SLICE_ARGS[@]}" \
  GRAPH_SCOPE="$GRAPH_SCOPE" \
  KOVO_GATE_BASE_REF="${KOVO_GATE_BASE_REF:-}" \
  KOVO_CONTRACT_BASE="${KOVO_CONTRACT_BASE:-}" \
  node - <<'EOF'
const { execFileSync, spawnSync } = require('node:child_process');
const { existsSync, lstatSync, readFileSync, readdirSync } = require('node:fs');
const { join } = require('node:path');
const root = process.env.ROOT_DIR || process.cwd();
const forceFull = process.env.FORCE_FULL_SCOPE === '1';
const sliceCount = Number(process.env.SLICE_COUNT || '0');
const explicitBase = (process.env.KOVO_GATE_BASE_REF || process.env.KOVO_CONTRACT_BASE || '').trim();
function git(...args) {
  return execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
}
function gitOk(...args) {
  try {
    return git(...args);
  } catch {
    return null;
  }
}
function fullPlan(reason, extra = {}) {
  return {
    mode: 'full',
    reason,
    baseRef: extra.baseRef ?? null,
    changedFiles: extra.changedFiles ?? [],
    runTsc: true,
    runUnwired: true,
    fastTestMode: 'full',
    scopedTestFiles: [],
    ...(extra.graphEligible ? { graphEligible: true } : {}),
  };
}
// A FULL verdict caused only by the changed PATHS (not forced/slice/git/base failures) may be
// re-planned by the opt-in reverse-import graph (`scripts/lib/test-impact.ts` re-applies every
// fail-closed rule itself). Any selector failure keeps the FULL plan.
function applyGraphScope(plan) {
  if (process.env.GRAPH_SCOPE !== '1' || plan.mode !== 'full' || !plan.graphEligible) return plan;
  const selector = join(root, 'scripts', 'lib', 'test-impact.ts');
  const keepFull = (why) => ({ ...plan, reason: `${plan.reason} [graph scope: ${why}]` });
  if (!existsSync(selector)) return keepFull('scripts/lib/test-impact.ts missing');
  const res = spawnSync(process.execPath, [selector, '--root', root, '--changed-stdin'], {
    cwd: root,
    input: plan.changedFiles.join('\n'),
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_FULL: '0' },
    timeout: 30000,
  });
  let impact;
  try {
    impact = JSON.parse(res.stdout);
  } catch {
    return keepFull(`selector failed (exit ${res.status ?? res.signal})`);
  }
  if (res.status !== 0 || !impact || impact.mode !== 'scoped' || !Array.isArray(impact.selectedTests)
      || impact.selectedTests.length === 0) {
    return keepFull(`full — ${impact?.reason ?? 'no result'}`);
  }
  return {
    mode: 'graph',
    reason: impact.reason,
    baseRef: plan.baseRef,
    changedFiles: plan.changedFiles,
    runTsc: true,
    runUnwired: true,
    fastTestMode: 'scoped',
    scopedTestFiles: impact.selectedTests,
    graph: {
      alwaysOn: impact.alwaysOnTests.length,
      closure: impact.closureTests.length,
      opaque: impact.opaqueTests.length,
      fastTestCount: impact.fastTestCount,
      elapsedMs: impact.elapsedMs,
    },
  };
}
function classify() {
  if (forceFull) {
    return fullPlan('forced full gate (KOVO_GATE_FULL=1 or --full)');
  }
  if (sliceCount > 0) {
    return fullPlan('targeted slice requested');
  }
  let baseSha = null;
  if (explicitBase) {
    baseSha = gitOk('rev-parse', '--verify', `${explicitBase}^{commit}`);
    if (!baseSha) {
      return fullPlan(`base ref '${explicitBase}' could not be resolved`);
    }
  } else {
    const branch = gitOk('rev-parse', '--abbrev-ref', 'HEAD');
    if (!branch) {
      return fullPlan('not inside a git repository');
    }
    if (branch !== 'main' && gitOk('rev-parse', '--verify', 'main^{commit}')) {
      baseSha = gitOk('merge-base', 'main', 'HEAD');
    } else if (branch !== 'main' && gitOk('rev-parse', '--verify', 'origin/main^{commit}')) {
      baseSha = gitOk('merge-base', 'origin/main', 'HEAD');
    } else if (branch === 'main') {
      baseSha = gitOk('rev-parse', '--verify', 'HEAD^{commit}');
    }
    if (!baseSha) {
      return fullPlan('base commit could not be determined');
    }
  }
  const changedSet = new Set();
  const addLines = (raw) => {
    if (!raw) return;
    for (const line of raw.split(/\r?\n/)) {
      const f = line.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (f) changedSet.add(f);
    }
  };
  // Committed diff against base (two-dot when baseSha is ancestor of HEAD, else merge-base diff).
  let committedDiff = null;
  if (gitOk('merge-base', '--is-ancestor', baseSha, 'HEAD') !== null) {
    committedDiff = gitOk('diff', '--name-only', baseSha, 'HEAD');
  } else {
    committedDiff = gitOk('diff', '--name-only', `${baseSha}...HEAD`);
  }
  if (committedDiff === null) {
    return fullPlan('failed to compute git diff against base', { baseRef: baseSha });
  }
  addLines(committedDiff);
  // Staged, unstaged, and untracked non-ignored working-tree changes.
  // Ignore ephemeral directory symlinks (`node_modules`, `worker/node_modules`, `build`)
  // created by `merge-stream.sh`/worktree setups (git's trailing-slash `.gitignore` rules
  // like `/build/` do not match symlinks).
  const EPHEMERAL_WORKTREE_SYMLINKS = new Set(['node_modules', 'worker/node_modules', 'build']);
  const staged = gitOk('diff', '--cached', '--name-only');
  const unstaged = gitOk('diff', '--name-only');
  const untracked = gitOk('ls-files', '--others', '--exclude-standard');
  if (staged === null || unstaged === null || untracked === null) {
    return fullPlan('failed to inspect working tree status', { baseRef: baseSha });
  }
  addLines(staged);
  addLines(unstaged);
  if (untracked) {
    for (const line of untracked.split(/\r?\n/)) {
      const f = line.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (!f) continue;
      if (EPHEMERAL_WORKTREE_SYMLINKS.has(f)) {
        try {
          if (lstatSync(join(root, f)).isSymbolicLink()) continue;
        } catch {}
      }
      changedSet.add(f);
    }
  }
  const changedFiles = [...changedSet].sort();
  if (changedFiles.length === 0) {
    return fullPlan('empty changed-file list', { baseRef: baseSha, changedFiles });
  }
  // Load confirmation-kernel manifest if present (fail-closed guard).
  const kernelFiles = new Set();
  const manifestPath = join(root, 'scripts', 'kernel-manifest.json');
  if (existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
      if (Array.isArray(manifest?.files)) {
        for (const f of manifest.files) {
          if (typeof f === 'string' && f.trim()) kernelFiles.add(f.trim());
        }
      }
    } catch {
      return fullPlan('failed to parse scripts/kernel-manifest.json', { baseRef: baseSha, changedFiles });
    }
  }
  const DENIED_PREFIXES = [
    'src/',
    'scripts/',
    'worker/',
    'benchmarks/',
    'public/',
    'tests/parity/',
    '.githooks/',
    'drizzle/',
    'local-lab/',
    'dist/',
  ];
  const DENIED_EXACT_OR_RE = [
    /^tsconfig[^/]*\.json$/i,
    /^package[^/]*\.json$/i,
  ];
  const TOP_LEVEL_TEST_RE = /^tests\/[^/]+\.test\.ts$/;
  const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|sh|bash|zsh|sql|py|rb|go|rs|c|cc|cpp|h|hpp)$/i;
  const ALLOWED_NON_CODE_ROOT_RE = /^(?:[^/]+\.md|LICENSE(?:\.[^/]+)?|\.gitignore|\.dockerignore|\.env\.example|\.editorconfig|\.gitattributes|\.nvmrc|\.node-version|CODEOWNERS|CITATION\.cff)$/i;
  const NON_CODE_DIR_PREFIXES = ['.github/', 'docs/', 'plans/', '.agents/', '.opencode/'];
  const NON_CODE_MARKDOWN_RE = /\.md$/i;
  const touchedTests = [];
  const nonCodeFiles = [];
  let hasTsFiles = false;
  let touchesArchitectureDoc = false;
  for (const f of changedFiles) {
    if (kernelFiles.has(f)) {
      return fullPlan(`touches confirmation-kernel file: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (DENIED_PREFIXES.some((p) => f.startsWith(p))) {
      return fullPlan(`touches code/config path: ${f}`, { baseRef: baseSha, changedFiles, graphEligible: true });
    }
    if (DENIED_EXACT_OR_RE.some((re) => re.test(f))) {
      return fullPlan(`touches project config file: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (f.startsWith('tests/')) {
      if (!TOP_LEVEL_TEST_RE.test(f)) {
        return fullPlan(`touches non-test or nested path under tests/: ${f}`, { baseRef: baseSha, changedFiles, graphEligible: true });
      }
      if (!existsSync(join(root, f))) {
        return fullPlan(`deleted/missing test file requires full inventory check: ${f}`, { baseRef: baseSha, changedFiles });
      }
      touchedTests.push(f);
      hasTsFiles = true;
      continue;
    }
    // Strict allowlist for non-code paths. Agent skill/hook docs (`.agents/**`, `.opencode/**`)
    // and Markdown anywhere else are non-code; Markdown under a DENIED_PREFIXES root (notably the
    // runtime prompt skills `src/skills/*.md`, and benchmark/local-lab specs read by harnesses)
    // already failed closed to FULL above. Code-extension files (e.g. `.opencode/**/*.sh`) never
    // qualify.
    const inAllowedNonCodeDir = NON_CODE_DIR_PREFIXES.some((p) => f.startsWith(p));
    const isAllowedNonCode =
      (inAllowedNonCodeDir && !CODE_EXT_RE.test(f)) ||
      ALLOWED_NON_CODE_ROOT_RE.test(f) ||
      NON_CODE_MARKDOWN_RE.test(f);
    if (!isAllowedNonCode) {
      return fullPlan(`path outside narrow allowlist: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (f === 'ARCHITECTURE.md') {
      touchesArchitectureDoc = true;
    }
    nonCodeFiles.push(f);
  }
  // Doc-pinned suites: a narrow non-code diff still runs (scoped, no tsc) every top-level
  // tests/*.test.ts that reads a touched non-code file by literal path (`'.agents/skills/x/SKILL.md'`)
  // or by path segments (`join(ROOT, '.agents', 'skills', 'x', 'SKILL.md')`), so a doc/skill edit can
  // never silently break a suite that pins that doc's contract. Unreadable test dir => fail closed.
  const docPinnedTests = [];
  if (nonCodeFiles.length > 0) {
    let testNames;
    try {
      testNames = readdirSync(join(root, 'tests')).filter((n) => n.endsWith('.test.ts')).sort();
    } catch {
      return fullPlan('failed to scan tests/ for doc-pinned suites', { baseRef: baseSha, changedFiles });
    }
    const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const matchers = nonCodeFiles.map((f) => {
      const segs = f.split('/').map(escapeRe);
      return { literal: f, segments: segs.length > 1 ? new RegExp(segs.join(`['"\`]\\s*,\\s*['"\`]`)) : null };
    });
    for (const name of testNames) {
      const rel = `tests/${name}`;
      if (touchedTests.includes(rel)) continue;
      let src;
      try {
        src = readFileSync(join(root, rel), 'utf8');
      } catch {
        continue;
      }
      if (matchers.some((m) => src.includes(m.literal) || (m.segments && m.segments.test(src)))) {
        docPinnedTests.push(rel);
      }
    }
  }
  const scopedTestFiles = [...touchedTests, ...docPinnedTests];
  // Note on check-unwired.ts: it scans `src/`, `scripts/`, `worker/`, `tests/`, `scripts/unwired-baseline.json`,
  // and `ARCHITECTURE.md`; its pass/fail verdict only depends on `src/`, `scripts/`, `worker/`,
  // `scripts/unwired-baseline.json`, and `ARCHITECTURE.md` (tests/** never change cycles, unwired exports, or
  // ARCHITECTURE.md citations). Therefore narrow diffs only need check-unwired.ts when ARCHITECTURE.md changed.
  return {
    mode: 'narrow',
    reason: touchedTests.length > 0
      ? `narrow test-only diff (${touchedTests.length} test file(s), ${changedFiles.length} total file(s))`
      : `narrow non-TS diff (${changedFiles.length} file(s))`,
    baseRef: baseSha,
    changedFiles,
    runTsc: hasTsFiles,
    runUnwired: touchesArchitectureDoc,
    fastTestMode: scopedTestFiles.length > 0 ? 'scoped' : 'skip',
    scopedTestFiles,
    docPinnedTestFiles: docPinnedTests,
  };
}
process.stdout.write(JSON.stringify(applyGraphScope(classify())));
EOF
)"

if (( PRINT_PLAN == 1 )); then
  printf '%s\n' "$SCOPE_PLAN_JSON"
  exit 0
fi

SCOPE_MODE="full"
SCOPE_REASON="default full gate"
RUN_TSC=1
RUN_UNWIRED=1
FAST_TEST_MODE="full"
CHANGED_FILE_COUNT=0
SCOPED_TEST_FILES=()

eval "$(
  SCOPE_PLAN_JSON="$SCOPE_PLAN_JSON" node - <<'EOF'
const plan = JSON.parse(process.env.SCOPE_PLAN_JSON || '{}');
const sh = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
console.log(`SCOPE_MODE=${sh(plan.mode || 'full')}`);
console.log(`SCOPE_REASON=${sh(plan.reason || 'default full gate')}`);
console.log(`RUN_TSC=${plan.runTsc === false ? 0 : 1}`);
console.log(`RUN_UNWIRED=${plan.runUnwired === false ? 0 : 1}`);
console.log(`FAST_TEST_MODE=${sh(plan.fastTestMode || 'full')}`);
console.log(`CHANGED_FILE_COUNT=${Array.isArray(plan.changedFiles) ? plan.changedFiles.length : 0}`);
const files = Array.isArray(plan.scopedTestFiles) ? plan.scopedTestFiles : [];
console.log(`SCOPED_TEST_FILES=(${files.map(sh).join(' ')})`);
EOF
)"

if (( PREFLIGHT == 1 )); then
  # Preflight never runs behavioral suites (and therefore never needs the vite prebuild);
  # check-prod-deps still runs and scans build/server/** only when it already exists.
  FAST_TEST_MODE="skip"
fi
# Secondary gate shard: only its fast-test shard; shard 1 owns static/trailer/tsc/unwired/prod-deps (+ any scoped set).
SKIP_WHY=""; (( SHARD_K == 1 )) || { RUN_TSC=0; RUN_UNWIRED=0; SKIP_WHY="owned by gate shard 1"; }
(( SHARD_K == 1 )) || [[ "$FAST_TEST_MODE" == "full" ]] || FAST_TEST_MODE="skip"

gate_t0="$(date +%s)"
fail=0
step() { printf '\n== %s\n' "$1"; }
run() { step "$1"; shift; if "$@"; then :; else echo "FAILED: $1" >&2; fail=1; fi; }

# Phase report rows: `status<TAB>seconds<TAB>label<TAB>log`. FAIL / ABORTED / KILLED are failures.
PHASE_ROWS=()
phase_secs() {
  local tf="$1" a b
  [[ -n "$tf" && -s "$tf" ]] || { echo "-"; return 0; }
  read -r a b <"$tf" || { echo "-"; return 0; }
  a="${a//[.,]/}"; b="${b//[.,]/}"
  [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || { echo "-"; return 0; }
  local d=$(( 10#$b - 10#$a ))
  (( d >= 0 )) || d=0
  printf '%d.%d' $(( d / 1000000 )) $(( (d / 100000) % 10 ))
}
phase_record() {
  local status="$1" label="$2" log="${3:-}" tf="${4:-}"
  PHASE_ROWS+=("${status}"$'\t'"$(phase_secs "$tf")"$'\t'"${label}"$'\t'"${log}")
}
phase_summary() {
  local row status secs label log failed=()
  step "phase summary"
  for row in "${PHASE_ROWS[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    printf '  %-8s %7ss  %s\n' "$status" "$secs" "$label"
    case "$status" in FAIL|ABORTED|KILLED) failed+=("$row");; esac
  done
  (( ${#failed[@]} > 0 )) || return 0
  local names=""
  for row in "${failed[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    names+="${names:+; }${label}"
  done
  echo "worker-gate: FAILED_PHASES=${names}"
  for row in "${failed[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    [[ -n "$log" && -s "$log" ]] || continue
    printf -- '-- %s %s (last 12 log lines)\n' "$status" "$label"
    grep -v -E '^[[:space:]]*$' "$log" | tail -n 12 | cut -c1-240 | sed 's/^/   | /'
  done
}

step "gate scope"
echo "mode=${SCOPE_MODE} (${SCOPE_REASON})"
echo "parallelism: cpus=${GATE_CPUS} mem=${GATE_MEM_MB}MB ci=${GATE_CI} low_cpu=${GATE_LOW_CPU} fast_jobs=${GATE_FAST_JOBS:-auto} (${GATE_FAST_JOBS_SOURCE}) tsc_heap=${GATE_TSC_HEAP_MB:-inherit}MB (${GATE_TSC_HEAP_SOURCE})"
[[ -z "$GATE_SHARD" ]] || echo "worker-gate shard: ${GATE_SHARD} (static/tsc/unwired run only on shard 1)"
(( PREFLIGHT == 1 )) && echo "preflight=1 (static + trailer + tsc + unwired only; fast suites and vite build skipped; NOT a merge gate)"

GATE_LOG_DIR="$(mktemp -d "${TMPDIR}/kovo-worker-gate-XXXXXX")"

# Every background check runs in its OWN process group (`set -m` while forking) so fail-fast can
# kill a whole subtree (run-fast-tests.sh -> node --test -> suites) with one `kill -- -<pgid>`.
# Completion is signalled by an rc file (never by zombie-prone `kill -0` alone).
BG_PGIDS=()
BG_LAST_PID=""
bg_launch() {
  local log="$1" rcf="$2"; shift 2
  set -m
  # `<rcf>.t` (start/end EPOCHREALTIME) is written BEFORE the rc file, so a visible rc always has timing.
  ( set +m; _t0="$EPOCHREALTIME"; "$@" >"$log" 2>&1 </dev/null; _rc=$?
    printf '%s %s\n' "$_t0" "$EPOCHREALTIME" >"${rcf}.t"; echo "$_rc" >"$rcf" ) </dev/null &
  BG_LAST_PID=$!
  set +m
  BG_PGIDS+=("$BG_LAST_PID")
}
# SIGTERM the process group, then escalate to SIGKILL if anything in it survives a short grace
# (a test runner that traps/ignores TERM must never outlive the gate or keep CPUs busy).
KILL_GROUP_GRACE_DS="${KOVO_GATE_KILL_GRACE_DS:-30}"
kill_group() {
  local pgid="$1" i
  [[ -n "$pgid" ]] || return 0
  kill -TERM -- "-$pgid" 2>/dev/null || kill -TERM "$pgid" 2>/dev/null || return 0
  for ((i = 0; i < KILL_GROUP_GRACE_DS; i++)); do
    kill -0 -- "-$pgid" 2>/dev/null || kill -0 "$pgid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL -- "-$pgid" 2>/dev/null || kill -KILL "$pgid" 2>/dev/null || true
}
gate_kill_all() {
  local pgid
  for pgid in "${BG_PGIDS[@]}"; do
    kill -0 "$pgid" 2>/dev/null && kill_group "$pgid"
  done
  return 0
}
trap 'gate_kill_all; rm -rf "$GATE_LOG_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 1. Fast static lints & structural wiring invariants (declared above in `static_checks_declare`).
#    Always run even for narrow diffs so git/trailer/ratchet invariants remain 100% enforced.
#    They are independent read-only scans (each writes only its own baseline, and only under an
#    explicit --write-baseline). They all run in ONE background process — `scripts/run-static-checks.ts`
#    (in-process `main()` per check + one shared `ts.createSourceFile` parse cache) — concurrently with
#    tsc / check-unwired / the fast suites below; per-check logs are replayed in declaration order.
#    Every check still runs unconditionally; a failure in any one still fails the gate, and the
#    runner's `static-firstfail` sentinel triggers fail-fast before the runner itself exits.
#    Trees that do not ship the runner (fixture mini-repos) fall back to one process per check.
STATIC_RUNNER=0
static_checks_launch() {
  STATIC_LABELS=()
  STATIC_SPECS=()
  static_checks_declare
  if [[ -f scripts/run-static-checks.ts ]]; then
    STATIC_RUNNER=1
    printf '%s\n' "${STATIC_SPECS[@]}" >"$GATE_LOG_DIR/static-specs.tsv"
    bg_launch "$GATE_LOG_DIR/static-runner.log" "$GATE_LOG_DIR/static-runner.rc" \
      node scripts/run-static-checks.ts --specs "$GATE_LOG_DIR/static-specs.tsv" --log-dir "$GATE_LOG_DIR"
    watch_check "static-runner" "static checks (single-process runner)" "$BG_LAST_PID" "$GATE_LOG_DIR/static-runner.rc"
    return 0
  fi
  local i
  local -a spec
  for i in "${!STATIC_SPECS[@]}"; do
    IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[$i]}"
    bg_launch "$GATE_LOG_DIR/static-$i.log" "$GATE_LOG_DIR/static-$i.rc" "${spec[@]:1}"
    watch_check "static-$i" "${STATIC_LABELS[$i]}" "$BG_LAST_PID" "$GATE_LOG_DIR/static-$i.rc"
  done
}
static_checks_report() {
  local i rc rcf static_failed=0 static_passed=0
  (( SHARD_K == 1 )) || { step "static checks"; echo "SKIPPED (${SKIP_WHY})"; }
  (( SHARD_K == 1 )) || { phase_record SKIPPED "static checks (${SKIP_WHY})"; return 0; }
  for i in "${!STATIC_LABELS[@]}"; do
    rc="${CHK_RC[static-$i]:-}"
    rcf="$GATE_LOG_DIR/static-$i.rc"
    if [[ -z "$rc" ]]; then
      if [[ -s "$rcf" ]]; then rc="$(<"$rcf")"; else rc="ABORTED"; fi
    fi
    step "${STATIC_LABELS[$i]}"
    [[ -f "$GATE_LOG_DIR/static-$i.log" ]] && cat "$GATE_LOG_DIR/static-$i.log"
    if [[ "$rc" == "ABORTED" ]]; then
      echo "ABORTED (fail-fast): ${STATIC_LABELS[$i]} did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
      fail=1
      static_failed=1
      phase_record ABORTED "static: ${STATIC_LABELS[$i]}" "$GATE_LOG_DIR/static-$i.log" "$rcf.t"
    elif (( $(rc_num "$rc") != 0 )); then
      echo "FAILED: ${STATIC_LABELS[$i]}" >&2
      fail=1
      static_failed=1
      phase_record FAIL "static: ${STATIC_LABELS[$i]}" "$GATE_LOG_DIR/static-$i.log" "$rcf.t"
    else
      static_passed=$(( static_passed + 1 ))
    fi
  done
  local agg_t="$GATE_LOG_DIR/static-runner.rc.t"
  (( STATIC_RUNNER == 1 )) || agg_t=""
  if (( static_failed == 0 )); then
    phase_record PASS "static checks (${static_passed}/${#STATIC_LABELS[@]})" "" "$agg_t"
  fi
  if (( STATIC_RUNNER == 1 )); then
    local runner_rc="${CHK_RC[static-runner]:-ABORTED}"
    step "static checks runner (single process, shared parse cache)"
    cat "$GATE_LOG_DIR/static-runner.log" 2>/dev/null
    if [[ "$runner_rc" != "0" ]] && (( static_failed == 0 )); then
      echo "FAILED: scripts/run-static-checks.ts exited ${runner_rc} without a per-check failure (runner error)" >&2
      fail=1
      phase_record FAIL "static checks runner (scripts/run-static-checks.ts)" "$GATE_LOG_DIR/static-runner.log" "$agg_t"
    fi
  fi
}

# Build-artifact consumers: suites that read build/server|build/client (or lazily `npm run build`
# themselves). Only these, plus check-prod-deps (scans build/server/**), need the SSR/client bundle.
test_needs_build() {
  case "$1" in tests/ux-*|tests/ui-*|tests/e2e-*) return 0;; esac
  grep -Eq "build/(server|client)|npm run build|['\"]build['\"]" "$1" 2>/dev/null
}
# Scoped (narrow) runs only prebuild when a scoped suite actually consumes the bundle; narrow
# non-code diffs (FAST_TEST_MODE=skip) and `--preflight` never run `vite build`.
scoped_needs_build() {
  local tf
  for tf in "${SCOPED_TEST_FILES[@]}"; do
    if test_needs_build "$tf"; then return 0; fi
  done
  return 1
}
if [[ "$FAST_TEST_MODE" == "full" ]] || { [[ "$FAST_TEST_MODE" == "scoped" ]] && scoped_needs_build; }; then
  NEED_PREBUILD=1
else
  NEED_PREBUILD=0
fi
# Prebuild overlap: when build/ is missing, `vite build` runs in the BACKGROUND (own process group)
# alongside tsc, static checks, and every fast suite that does not consume build/. Only
# check-prod-deps and the build-consumer suites (`test_needs_build`) are held back until it finishes,
# so they see exactly the complete bundle they saw when the build blocked everything upfront.
# 2-box pool runs (KOVO_FAST_TESTS_POOL) keep the blocking prebuild: pool sharding is unscoped-only.
PREBUILD_BG=0
PREBUILD_STATE="none"   # none | running | done
PREBUILD_RC=""
PREBUILD_PID=""
PREBUILD_T0=0
if (( NEED_PREBUILD == 1 )) && [[ -f package.json && -x node_modules/.bin/vite ]] \
  && [[ ! -f build/server/server.js || ! -d build/client ]]; then
  if [[ "${KOVO_FAST_TESTS_POOL:-0}" == "1" || "${KOVO_FAST_TESTS_POOL:-}" == "true" ]]; then
    step "prebuild (build/ missing; blocking for --pool)"
    if npm run build >"$GATE_LOG_DIR/build.log" 2>&1; then
      echo "PASS: npm run build"
    else
      tail -20 "$GATE_LOG_DIR/build.log"
      echo "WARN: npm run build failed; UI suites will report it" >&2
    fi
  else
    step "prebuild (build/ missing; background)"
    PREBUILD_BG=1
    PREBUILD_STATE="running"
    PREBUILD_T0="$(date +%s)"
    bg_launch "$GATE_LOG_DIR/build.log" "$GATE_LOG_DIR/build.rc" npm run build
    PREBUILD_PID=$BG_LAST_PID
    echo "started: npm run build (pgid ${PREBUILD_PID}); check-prod-deps + build-consumer suites wait for it"
  fi
fi

step "dispatch funnel wiring invariant"
# C17-P3: the multi-trial expansion half was deleted as dead scheduling; the stop guard remains the invariant.
if grep -q 'evaluateDispatchStop(' src/server/execution.ts; then
  echo "PASS: dispatch funnel wiring present in src/server/execution.ts"
  phase_record PASS "dispatch funnel wiring invariant"
else
  echo "FAILED: dispatch funnel wiring invariant missing from src/server/execution.ts" >&2
  fail=1
  phase_record FAIL "dispatch funnel wiring invariant"
fi

step "confirmation-consistency wiring invariant"
if grep -q "invariant.confirmation_evidence" src/server/store.ts \
   && grep -q 'findings_confirmation_evidence_insert' src/server/store.ts \
   && grep -q 'enforceConfirmationEvidence(' src/server/store.ts; then
  echo "PASS: confirmation-consistency wiring present in src/server/store.ts"
  phase_record PASS "confirmation-consistency wiring invariant"
else
  echo "FAILED: confirmation-consistency wiring invariant missing from src/server/store.ts" >&2
  fail=1
  phase_record FAIL "confirmation-consistency wiring invariant"
fi

# 2. Run typecheck (seeded incremental `tsc`), unwired-export ratchet (`check-unwired.ts`),
#    and fast behavioral suites in parallel (alongside the static checks above) according to the
#    resolved scope plan (stays <60s; never runs Playwright/Docker/dogfood).
TSC_CACHE_DIR="${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}"
TSC_CACHE_FILE="${KOVO_TSC_CACHE_FILE:-${TSC_CACHE_DIR}/main.tsbuildinfo}"
TSC_LOCAL_BUILDINFO="${ROOT}/.kovo/tsc.tsbuildinfo"
TSC_INCREMENTAL="${KOVO_TSC_INCREMENTAL:-1}"
TSC_SEEDED=0

# A usable incremental buildinfo: valid JSON with a TS `version` and a NON-EMPTY `fileNames`.
tsc_buildinfo_valid() {
  [[ -s "$1" ]] || return 1
  node -e '
    const fs = require("node:fs");
    const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!d || typeof d !== "object" || !Array.isArray(d.fileNames) || d.fileNames.length === 0
        || typeof d.version !== "string" || d.version.length === 0) process.exit(1);
  ' "$1" 2>/dev/null
}
# Discard a corrupt local buildinfo before running tsc so it rebuilds cleanly (keeps a valid one).
tsc_validate_local_buildinfo() {
  [[ -f "$TSC_LOCAL_BUILDINFO" ]] || return 0
  tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" || rm -f "$TSC_LOCAL_BUILDINFO"
  return 0
}

# Warm reuse (`.sha` = commit last typechecked at): a valid local buildinfo stamped at an ancestor of HEAD that descends
# from the seed's stamp is at least as warm as the seed, so a newer-mtime seed never clobbers it (unstamped: mtime rule).
tsc_local_warm() {
  local l s
  l="$(head -n1 "${TSC_LOCAL_BUILDINFO}.sha" 2>/dev/null)"; s="$(head -n1 "${TSC_CACHE_FILE}.sha" 2>/dev/null)"
  [[ "$l" =~ ^[0-9a-f]{40}$ && "$s" =~ ^[0-9a-f]{40}$ ]] && tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" || return 1
  git merge-base --is-ancestor "$l" HEAD 2>/dev/null && git merge-base --is-ancestor "$s" "$l" 2>/dev/null
}
tsc_should_seed() {
  [[ -f "$TSC_CACHE_FILE" ]] && [[ ! -f "$TSC_LOCAL_BUILDINFO" || "$TSC_CACHE_FILE" -nt "$TSC_LOCAL_BUILDINFO" ]] && ! tsc_local_warm
}
run_typecheck_incremental() {
  # Heap for tsc only (never leaks into the static checks / fast suites); see gate_parallelism_plan.
  [[ -n "${GATE_TSC_HEAP_MB:-}" ]] && export NODE_OPTIONS="${NODE_OPTIONS:+${NODE_OPTIONS} }--max-old-space-size=${GATE_TSC_HEAP_MB}"
  if [[ "$TSC_INCREMENTAL" == "0" ]]; then
    npm run check
    return $?
  fi

  mkdir -p "${ROOT}/.kovo"

  # Validate any existing local .tsbuildinfo and seed from host cache when absent or older.
  # Rebases symlinked node_modules/ relative prefixes in `fileNames` so cross-worktree seeds
  # achieve full incremental cache reuse even when worktrees sit at different directory depths.
  # A degenerate seed (no TS `version` or an EMPTY `fileNames`, e.g. a test fixture stub promoted into
  # the host cache) is rejected WITHOUT touching a valid local buildinfo: it used to replace a warm
  # local cache and force a cold ~35-50s typecheck on every gate.
  if tsc_should_seed; then
    rm -f "${TSC_LOCAL_BUILDINFO}.sha"
    node - "$ROOT" "$TSC_CACHE_FILE" "$TSC_LOCAL_BUILDINFO" <<'EOF' 2>/dev/null || tsc_validate_local_buildinfo
const fs = require('node:fs');
const path = require('node:path');
const [rootDir, seedFile, localFile] = process.argv.slice(2);
const raw = fs.readFileSync(seedFile, 'utf8');
const data = JSON.parse(raw);
if (!data || typeof data !== 'object' || !Array.isArray(data.fileNames) || data.fileNames.length === 0
    || typeof data.version !== 'string' || data.version.length === 0) {
  process.exit(1);
}
const localDir = path.dirname(localFile);
const toPosix = (p) => p.split(path.sep).join('/');
const nmPath = path.join(rootDir, 'node_modules');
const wnmPath = path.join(rootDir, 'worker', 'node_modules');
const nmRel = fs.existsSync(nmPath) ? toPosix(path.relative(localDir, fs.realpathSync(nmPath))) : null;
const wnmRel = fs.existsSync(wnmPath) ? toPosix(path.relative(localDir, fs.realpathSync(wnmPath))) : null;
if (nmRel || wnmRel) {
  data.fileNames = data.fileNames.map((entry) => {
    if (typeof entry !== 'string') return entry;
    if (wnmRel) {
      const wm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)worker\/node_modules(\/.*)$/);
      if (wm) return `${wnmRel}${wm[1]}`;
    }
    if (nmRel) {
      const nm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)node_modules(\/.*)$/);
      if (nm) return `${nmRel}${nm[1]}`;
    }
    return entry;
  });
}
const tmpFile = `${localFile}.tmp.${process.pid}`;
fs.writeFileSync(tmpFile, JSON.stringify(data));
fs.renameSync(tmpFile, localFile);
EOF
  elif [[ -f "$TSC_LOCAL_BUILDINFO" ]]; then
    tsc_validate_local_buildinfo
  fi

  local tsc_bin="${ROOT}/node_modules/.bin/tsc"
  if [[ -x "$tsc_bin" ]]; then
    "$tsc_bin" --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo
  else
    npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo
  fi
}

tsc_pid=""
unwired_pid=""
fast_pid=""
tsc_rc=0
unwired_rc=0
fast_rc=0
FAILFAST_GRACE_S="${KOVO_GATE_FAILFAST_GRACE_S:-8}"
FAILFAST_REASON=""
FAST_KILLED=0
# Build-consumer suites never launched because fail-fast killed the prebuild. Distinct from
# FAST_KILLED so a still-running early `fast` group is still killed by the supervisor (BH7-05).
FAST_LATE_SKIPPED=0
declare -A CHK_RC=() CHK_PID=() CHK_RCFILE=() CHK_LABEL=()
CHK_KEYS=()
watch_check() {
  local key="$1" label="$2" pid="$3" rcf="$4"
  CHK_KEYS+=("$key")
  CHK_LABEL[$key]="$label"
  CHK_PID[$key]="$pid"
  CHK_RCFILE[$key]="$rcf"
}

# A synchronous wiring-invariant failure above is already a static failure: do not even start
# the fast suites (fail-fast), but still run every other static check so all issues are printed.
(( fail != 0 )) && FAILFAST_REASON="wiring invariant"

if (( RUN_TSC == 1 )); then
  [[ "$TSC_INCREMENTAL" != "0" ]] && tsc_should_seed && TSC_SEEDED=1
  bg_launch "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc" run_typecheck_incremental
  tsc_pid=$BG_LAST_PID
  watch_check tsc "typecheck" "$tsc_pid" "$GATE_LOG_DIR/tsc.rc"
fi

if (( RUN_UNWIRED == 1 )); then
  bg_launch "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc" node scripts/check-unwired.ts
  unwired_pid=$BG_LAST_PID
  watch_check unwired "unwired-export ratchet" "$unwired_pid" "$GATE_LOG_DIR/unwired.rc"
fi

# Fast-suite plan: one run launched now (`fast`), plus — only while a background prebuild is in
# flight — a second run of the build-consumer suites launched the moment the build finishes
# (`fast-late`, see `prebuild_harvest`). Without a background prebuild everything runs in `fast`.
FAST_CMD=(bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json)
FAST_SEL_ARGS=()
FAST_LATE_ARGS=()
fast_late_pid=""
if [[ "$FAST_TEST_MODE" == "scoped" ]]; then
  for tf in "${SCOPED_TEST_FILES[@]}"; do
    FAST_SEL_ARGS+=(--file "$tf")
  done
elif [[ -n "$GATE_SHARD" ]]; then
  FAST_SEL_ARGS=(--shard "$GATE_SHARD")
fi
FAST_NOW_ARGS=("${FAST_SEL_ARGS[@]}")
FAST_RUN_NOW=0
FAST_RUN_LATE=0
[[ "$FAST_TEST_MODE" == "full" ]] || [[ "$FAST_TEST_MODE" == "scoped" && ${#SCOPED_TEST_FILES[@]} -gt 0 ]] && FAST_RUN_NOW=1

# Partition the selected suites into build consumers (late) and everything else (now). A full
# run first takes the whole-corpus inventory (`--check-only --shard 1/1`): that pass performs the
# same quarantine validation + orphan/accounting checks as an unscoped run, which the two
# `--files-from` runs would otherwise skip. Any inventory failure falls back to the unsplit run,
# simply launched after the build (it then reports the inventory errors itself).
fast_partition_for_prebuild() {
  local list="$GATE_LOG_DIR/fast-selected.files" tf
  local early="$GATE_LOG_DIR/fast-now.files" late="$GATE_LOG_DIR/fast-late.files"
  if [[ "$FAST_TEST_MODE" == "full" ]]; then
    bash scripts/run-fast-tests.sh --check-only --json --shard "${GATE_SHARD:-1/1}" --quarantine tests/QUARANTINE.json \
      >"$GATE_LOG_DIR/fast-inventory.json" 2>"$GATE_LOG_DIR/fast-inventory.err" || return 1
    node -e '
      const j = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"))
      if (!j || j.ok !== true || !Array.isArray(j.shardFiles) || j.shardFiles.length === 0) process.exit(1)
      process.stdout.write(j.shardFiles.join("\n") + "\n")
    ' "$GATE_LOG_DIR/fast-inventory.json" >"$list" 2>>"$GATE_LOG_DIR/fast-inventory.err" || return 1
  else
    printf '%s\n' "${SCOPED_TEST_FILES[@]}" >"$list"
  fi
  : >"$early"
  : >"$late"
  while IFS= read -r tf; do
    [[ -n "$tf" ]] || continue
    if test_needs_build "$tf"; then echo "$tf" >>"$late"; else echo "$tf" >>"$early"; fi
  done <"$list"
  FAST_RUN_NOW=0
  FAST_NOW_ARGS=()
  if [[ -s "$early" ]]; then FAST_RUN_NOW=1; FAST_NOW_ARGS=(--files-from "$early"); fi
  if [[ -s "$late" ]]; then FAST_RUN_LATE=1; FAST_LATE_ARGS=(--files-from "$late"); fi
  echo "fast suites: $(wc -l <"$early") start now, $(wc -l <"$late") build consumer(s) wait for the background prebuild"
}

if [[ -n "$FAILFAST_REASON" && "$FAST_TEST_MODE" != "skip" ]]; then
  FAST_KILLED=1
  FAST_RUN_NOW=0
elif (( FAST_RUN_NOW == 1 && PREBUILD_BG == 1 )); then
  step "fast-suite split (background prebuild)"
  if ! fast_partition_for_prebuild; then
    echo "WARN: fast-suite inventory failed; running the unsplit fast suites after the prebuild" >&2
    FAST_RUN_NOW=0
    FAST_RUN_LATE=1
    FAST_LATE_ARGS=("${FAST_SEL_ARGS[@]}")
  fi
fi
if (( FAST_RUN_NOW == 1 )); then
  bg_launch "$GATE_LOG_DIR/fast.log" "$GATE_LOG_DIR/fast.rc" "${FAST_CMD[@]}" "${FAST_NOW_ARGS[@]}"
  fast_pid=$BG_LAST_PID
fi

# Background-prebuild supervisor hook (called from the fail-fast loop below). On completion (pass
# or fail — a failed build stays a WARN, exactly like the blocking prebuild) it launches the
# deferred check-prod-deps check and the build-consumer suites. On fail-fast it kills the build and
# removes its completion sentinel so the next gate run rebuilds instead of trusting a partial bundle.
prebuild_harvest() {
  [[ "$PREBUILD_STATE" == "running" ]] || return 0
  if [[ -n "$FAILFAST_REASON" ]]; then
    kill_group "$PREBUILD_PID"
    wait "$PREBUILD_PID" 2>/dev/null
    PREBUILD_STATE="done"
    PREBUILD_RC="KILLED"
    [[ -L build ]] || rm -f -- build/server/server.js
    if (( FAST_RUN_LATE == 1 )); then FAST_LATE_SKIPPED=1; fi
    return 0
  fi
  [[ ! -s "$GATE_LOG_DIR/build.rc" ]] && kill -0 "$PREBUILD_PID" 2>/dev/null && return 0
  wait "$PREBUILD_PID" 2>/dev/null
  if [[ -s "$GATE_LOG_DIR/build.rc" ]]; then PREBUILD_RC="$(<"$GATE_LOG_DIR/build.rc")"; else PREBUILD_RC="125"; fi
  PREBUILD_STATE="done"
  PREBUILD_DONE_S="$(date +%s)"
  (( SHARD_K > 1 )) || bg_launch "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc" "${PROD_DEPS_CMD[@]}"
  (( SHARD_K > 1 )) || watch_check prod-deps "$PROD_DEPS_LABEL" "$BG_LAST_PID" "$GATE_LOG_DIR/prod-deps.rc"
  if (( FAST_RUN_LATE == 1 )); then
    bg_launch "$GATE_LOG_DIR/fast-late.log" "$GATE_LOG_DIR/fast-late.rc" "${FAST_CMD[@]}" "${FAST_LATE_ARGS[@]}"
    fast_late_pid=$BG_LAST_PID
  fi
  pending=1
}

# Static checks start after the fast suites so the longest (LPT-first) suites claim CPUs at t=0.
(( SHARD_K > 1 )) || static_checks_launch

# Fail-fast supervisor: poll rc files; on the first static/tsc/unwired failure kill the fast-suite
# process group at once, give sibling checks FAILFAST_GRACE_S to report, then abort stragglers.
# Preflight has no suites to kill and waits for every check (complete feedback, <=15s).
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; echo "${t:0:${#t}-3}"; }
failfast_t0=""
[[ -n "$FAILFAST_REASON" ]] && failfast_t0="$(now_ms)"
while :; do
  pending=0
  for key in "${CHK_KEYS[@]}"; do
    [[ -n "${CHK_RC[$key]:-}" ]] && continue
    rcf="${CHK_RCFILE[$key]}"
    if [[ -s "$rcf" ]] || ! kill -0 "${CHK_PID[$key]}" 2>/dev/null; then
      wait "${CHK_PID[$key]}" 2>/dev/null
      if [[ -s "$rcf" ]]; then CHK_RC[$key]="$(<"$rcf")"; else CHK_RC[$key]="ABORTED"; fi
      if [[ "${CHK_RC[$key]}" != "0" && -z "$FAILFAST_REASON" ]]; then
        FAILFAST_REASON="${CHK_LABEL[$key]}"
        failfast_t0="$(now_ms)"
      fi
    else
      pending=1
    fi
  done
  if [[ -z "$FAILFAST_REASON" && -s "$GATE_LOG_DIR/static-firstfail" ]]; then
    FAILFAST_REASON="$(<"$GATE_LOG_DIR/static-firstfail")"
    failfast_t0="$(now_ms)"
  fi

  prebuild_harvest

  fast_alive=0
  fast_alive_pgids=()
  if [[ -n "$fast_pid" && ! -s "$GATE_LOG_DIR/fast.rc" ]] && kill -0 "$fast_pid" 2>/dev/null; then
    fast_alive=1
    fast_alive_pgids+=("$fast_pid")
  fi
  if [[ -n "$fast_late_pid" && ! -s "$GATE_LOG_DIR/fast-late.rc" ]] && kill -0 "$fast_late_pid" 2>/dev/null; then
    fast_alive=1
    fast_alive_pgids+=("$fast_late_pid")
  fi
  if [[ -n "$FAILFAST_REASON" && $fast_alive -eq 1 && $FAST_KILLED -eq 0 ]]; then
    echo "worker-gate: FAIL-FAST — '${FAILFAST_REASON}' failed; killing fast suites (pgid ${fast_alive_pgids[*]})" >&2
    for pgid in "${fast_alive_pgids[@]}"; do kill_group "$pgid"; done
    FAST_KILLED=1
    fast_alive=0
  fi

  (( pending == 0 && fast_alive == 0 )) && [[ "$PREBUILD_STATE" != "running" ]] && break
  if (( pending == 1 && PREFLIGHT == 0 )) && [[ -n "$FAILFAST_REASON" ]] \
    && (( $(now_ms) - failfast_t0 >= FAILFAST_GRACE_S * 1000 )); then
    for key in "${CHK_KEYS[@]}"; do
      [[ -z "${CHK_RC[$key]:-}" && ! -s "${CHK_RCFILE[$key]}" ]] && kill_group "${CHK_PID[$key]}"
    done
    for key in "${CHK_KEYS[@]}"; do
      [[ -n "${CHK_RC[$key]:-}" ]] && continue
      wait "${CHK_PID[$key]}" 2>/dev/null
      if [[ -s "${CHK_RCFILE[$key]}" ]]; then CHK_RC[$key]="$(<"${CHK_RCFILE[$key]}")"; else CHK_RC[$key]="ABORTED"; fi
    done
    continue
  fi
  sleep 0.1
done

if [[ -n "$fast_pid" ]]; then
  wait "$fast_pid" 2>/dev/null
  if [[ -s "$GATE_LOG_DIR/fast.rc" ]]; then fast_rc="$(<"$GATE_LOG_DIR/fast.rc")"; else fast_rc=143; fi
fi
# Normalise rc strings: anything non-numeric (ABORTED) is a failure, never an arithmetic 0.
rc_num() { if [[ "$1" =~ ^[0-9]+$ ]]; then echo "$1"; else echo 125; fi; }
fast_rc="$(rc_num "$fast_rc")"
if [[ -n "$fast_late_pid" ]]; then
  wait "$fast_late_pid" 2>/dev/null
  fast_late_rc=143
  if [[ -s "$GATE_LOG_DIR/fast-late.rc" ]]; then fast_late_rc="$(rc_num "$(<"$GATE_LOG_DIR/fast-late.rc")")"; fi
  if (( fast_rc == 0 )); then fast_rc="$fast_late_rc"; fi
fi
if [[ -n "$tsc_pid" ]]; then tsc_rc="$(rc_num "${CHK_RC[tsc]:-ABORTED}")"; fi
if [[ -n "$unwired_pid" ]]; then unwired_rc="$(rc_num "${CHK_RC[unwired]:-ABORTED}")"; fi

if (( PREBUILD_BG == 1 )); then
  step "prebuild (background npm run build)"
  if [[ "$PREBUILD_RC" == "0" ]]; then
    echo "PASS: npm run build (background, finished $(( ${PREBUILD_DONE_S:-$(date +%s)} - PREBUILD_T0 ))s after start)"
    phase_record PASS "prebuild (background npm run build)" "" "$GATE_LOG_DIR/build.rc.t"
  elif [[ "$PREBUILD_RC" == "KILLED" ]]; then
    echo "prebuild: KILLED (fail-fast after '${FAILFAST_REASON}' failed; partial build/ invalidated)" >&2
    phase_record STOPPED "prebuild (background npm run build; killed by fail-fast)"
  else
    tail -20 "$GATE_LOG_DIR/build.log"
    echo "WARN: npm run build failed; UI suites will report it" >&2
    phase_record WARN "prebuild (background npm run build)" "" "$GATE_LOG_DIR/build.rc.t"
  fi
fi

static_checks_report

# check-prod-deps deferred behind the background prebuild (registered via watch_check on launch).
if (( PREBUILD_BG == 1 && SHARD_K == 1 )); then
  prod_deps_rc="${CHK_RC[prod-deps]:-ABORTED}"
  step "$PROD_DEPS_LABEL"
  [[ -f "$GATE_LOG_DIR/prod-deps.log" ]] && cat "$GATE_LOG_DIR/prod-deps.log"
  if [[ "$prod_deps_rc" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): ${PROD_DEPS_LABEL} (deferred until the background prebuild finished) did not run to completion after the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
    fail=1
    phase_record ABORTED "$PROD_DEPS_LABEL" "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc.t"
  elif (( $(rc_num "$prod_deps_rc") != 0 )); then
    echo "FAILED: ${PROD_DEPS_LABEL}" >&2
    fail=1
    phase_record FAIL "$PROD_DEPS_LABEL" "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc.t"
  else
    phase_record PASS "$PROD_DEPS_LABEL" "" "$GATE_LOG_DIR/prod-deps.rc.t"
  fi
fi

step "typecheck"
if (( RUN_TSC == 0 )); then
  echo "typecheck: SKIPPED (${SKIP_WHY:-narrow non-TS diff: ${CHANGED_FILE_COUNT} files})"
  phase_record SKIPPED "typecheck"
else
  cat "$GATE_LOG_DIR/tsc.log"
  if [[ "${CHK_RC[tsc]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): typecheck did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
    phase_record ABORTED "typecheck" "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc.t"
  elif (( tsc_rc != 0 )); then
    echo "FAILED: typecheck (tsc --noEmit --incremental)" >&2
    fail=1
    phase_record FAIL "typecheck" "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc.t"
  else
    phase_record PASS "typecheck" "" "$GATE_LOG_DIR/tsc.rc.t"
    if [[ "$TSC_INCREMENTAL" != "0" ]]; then
      echo "PASS: typecheck (incremental${TSC_SEEDED:+, seeded=${TSC_SEEDED}})"
      tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" && git rev-parse --verify HEAD >"${TSC_LOCAL_BUILDINFO}.sha" 2>/dev/null
      # Atomically refresh host seed cache (+ its `.sha` stamp) when running cleanly on main.
      if tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" && [[ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" == "main" ]]; then
        if [[ -z "$(git status --porcelain --untracked-files=no 2>/dev/null | head -1)" ]]; then
          if mkdir -p "$(dirname "$TSC_CACHE_FILE")" 2>/dev/null; then
            tmp_cache="${TSC_CACHE_FILE}.tmp.$$"
            if cp "$TSC_LOCAL_BUILDINFO" "$tmp_cache" 2>/dev/null && mv -f "$tmp_cache" "$TSC_CACHE_FILE" 2>/dev/null; then
              cp "${TSC_LOCAL_BUILDINFO}.sha" "${TSC_CACHE_FILE}.sha" 2>/dev/null || rm -f "${TSC_CACHE_FILE}.sha"
            else
              rm -f "$tmp_cache" 2>/dev/null || true
            fi
          fi
        fi
      fi
    else
      echo "PASS: typecheck"
    fi
  fi
fi

step "unwired-export / cycle / doc-citation ratchet"
if (( RUN_UNWIRED == 0 )); then
  echo "unwired-export ratchet: SKIPPED (${SKIP_WHY:-narrow diff does not touch src/, scripts/, worker/, or ARCHITECTURE.md})"
  phase_record SKIPPED "unwired-export ratchet"
else
  cat "$GATE_LOG_DIR/unwired.log"
  if [[ "${CHK_RC[unwired]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): unwired-export ratchet did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
    phase_record ABORTED "unwired-export ratchet" "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc.t"
  elif (( unwired_rc != 0 )); then
    echo "FAILED: unwired-export ratchet (node scripts/check-unwired.ts)" >&2
    fail=1
    phase_record FAIL "unwired-export ratchet" "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc.t"
  else
    phase_record PASS "unwired-export ratchet" "" "$GATE_LOG_DIR/unwired.rc.t"
  fi
fi

step "fast behavioral suites + quarantine/orphan gate"
if (( PREFLIGHT == 1 )); then
  echo "fast-tests: SKIPPED (--preflight; merge-stream.sh runs them on the merged tree)"
  phase_record SKIPPED "fast behavioral suites (--preflight)"
elif [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (${SKIP_WHY:-narrow non-code diff})"
  phase_record SKIPPED "fast behavioral suites (${SKIP_WHY:-narrow non-code diff})"
elif (( FAST_KILLED == 1 || FAST_LATE_SKIPPED == 1 )); then
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && tail -5 "$GATE_LOG_DIR/fast.log"
  echo "fast-tests: KILLED (fail-fast after '${FAILFAST_REASON}' failed; fix the static failure and re-run)" >&2
  fail=1
  phase_record KILLED "fast behavioral suites (fail-fast after '${FAILFAST_REASON}')"
else
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && cat "$GATE_LOG_DIR/fast.log"
  if [[ -f "$GATE_LOG_DIR/fast-late.log" ]]; then
    printf '\n-- build-consumer suites (after background prebuild)\n'
    cat "$GATE_LOG_DIR/fast-late.log"
  fi
  # Failing-phase log for the summary tail: the build-consumer run when it is the one that failed.
  fast_phase_log="$GATE_LOG_DIR/fast.log"
  [[ ! -f "$fast_phase_log" ]] || [[ -n "$fast_late_pid" && "${fast_late_rc:-0}" != "0" ]] && fast_phase_log="$GATE_LOG_DIR/fast-late.log"
  if (( fast_rc != 0 )); then
    echo "FAILED: fast behavioral suites / quarantine / orphan check" >&2
    fail=1
    phase_record FAIL "fast behavioral suites / quarantine / orphan check" "$fast_phase_log" "$GATE_LOG_DIR/fast.rc.t"
  else
    phase_record PASS "fast behavioral suites / quarantine / orphan check" "" "$GATE_LOG_DIR/fast.rc.t"
  fi
fi

if (( ${#SLICE_ARGS[@]} > 0 && fail != 0 )); then
  step "targeted slice"
  echo "skipped (fail-fast: gate already failed)"
elif (( ${#SLICE_ARGS[@]} > 0 )); then
  slice_t="$GATE_LOG_DIR/slice.t"
  pre_fail=$fail
  _st="$EPOCHREALTIME"
  run "targeted slice" bash scripts/bench-slice.sh "${SLICE_ARGS[@]}"
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$slice_t"
  phase_record "$([[ $fail -eq $pre_fail ]] && echo PASS || echo FAIL)" "targeted slice (bench-slice.sh)" "" "$slice_t"
else
  step "targeted slice"
  echo "skipped (pass --app <app> [--class <class>] to include it)"
fi

if (( FULL == 1 && fail != 0 )); then
  step "full release gate"
  echo "skipped (fail-fast: gate already failed)"
elif (( FULL == 1 )); then
  step "full release gate"
  pre_fail=$fail
  _st="$EPOCHREALTIME"
  if newgrp docker -c "cd '$ROOT' && bash docs/reverify-v5.sh --full"; then :; else
    # newgrp may be unavailable; fall back only if docker is already accessible.
    if bash docs/reverify-v5.sh --full; then :; else echo "FAILED: full gate" >&2; fail=1; fi
  fi
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$GATE_LOG_DIR/full.t"
  phase_record "$([[ $fail -eq $pre_fail ]] && echo PASS || echo FAIL)" "full release gate (reverify-v5.sh --full)" "" "$GATE_LOG_DIR/full.t"
fi

phase_summary

gate_elapsed=$(( $(date +%s) - gate_t0 ))
if (( PREFLIGHT == 1 )); then
  printf '\nworker-gate: PREFLIGHT %s (%ss; not a merge gate — merge-stream.sh runs the full gate)\n' \
    "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
else
  printf '\nworker-gate: %s (%ss)\n' "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
fi
exit "$fail"
