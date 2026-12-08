# shellcheck shell=bash
# Early parallel Layer-1 flip gate for integration promotions (C29-LATENCY S6). Sourced by scripts/merge-stream.sh.
#
# When a single-branch merge promotes an integration cutover — `--integration`, or a stream ref matching
# `agents/c*-cutover*` — AND the merged range touches `src/server/engine/**` or `src/server/core/budgets/**`,
# `bash scripts/verify-flip-gates.sh --layer1 --skip-build` (the hermetic Hostile Multi-Origin Black-Box + Workflow UI
# Durable Transcript E2E) starts in the merged tree IN PARALLEL with the fast gate, so Layer-1 regressions surface in
# the same merge instead of ~30m later in post-merge review. Its verdict is collected after the gate and fails the
# merge closed (`GATE_FAILED`, base untouched). Ordinary feature merges never match and stay on the <70s path.
#
# Interface (all no-ops unless a run was started): early_layer1_start <base> <merged> <ref>, early_layer1_collect
# (rc of the Layer-1 run; sets EARLY_L1_REASON on failure), early_layer1_abort (EXIT trap: kills the process group).

EARLY_L1_PID=""
EARLY_L1_DIR=""
EARLY_L1_REASON=""
EARLY_L1_PATHS_RE='^src/server/(engine|core/budgets)/'
EARLY_L1_CUTOVER_RE='(^|/)agents/c[^/,]*-cutover'

# early_layer1_wanted <worktree> <base_sha> <merged_sha> <stream_ref>: 0 when this merge is an engine/budget
# integration promotion and the merged tree ships the flip-gate script.
early_layer1_wanted() {
  local wt="$1" base="$2" merged="$3" ref="$4"
  [[ "$merged" != "$base" && -f "${wt}/scripts/verify-flip-gates.sh" ]] || return 1
  if [[ "${INTEGRATION_PROMOTION:-0}" != "1" && ! "$ref" =~ $EARLY_L1_CUTOVER_RE ]]; then return 1; fi
  git -C "$wt" diff --name-only "${base}..${merged}" | grep -Eq "$EARLY_L1_PATHS_RE"
}

# early_layer1_start <base_sha> <merged_sha> <stream_ref>: launch Layer 1 in its own process group (idempotent).
early_layer1_start() {
  [[ -z "$EARLY_L1_PID" ]] || return 0
  early_layer1_wanted "$WORKTREE_DIR" "$1" "$2" "$3" || return 0
  local root="${KOVO_MERGE_LOG_DIR:-${KOVO_STATE_DIR:-${STATE_DIR}}/merge-logs}"
  mkdir -p "$root"
  EARLY_L1_DIR="$(mktemp -d "${root%/}/early-layer1-$(date +%Y%m%d-%H%M%S)-XXXXXX")"
  local args=(--layer1 --artifacts "${EARLY_L1_DIR}/artifacts" --out "${EARLY_L1_DIR}/flip-gates.json")
  # --skip-build reuses the merged tree's build/ (prepare_build); without one the flip gate must build it itself.
  [[ -f "${WORKTREE_DIR}/build/server/server.js" ]] && args+=(--skip-build)
  local runner=()
  command -v setsid >/dev/null 2>&1 && runner=(setsid -w)
  "${runner[@]}" bash -c 'cd "$1" && shift && exec bash scripts/verify-flip-gates.sh "$@"' _ "$WORKTREE_DIR" "${args[@]}" \
    >"${EARLY_L1_DIR}/layer1.log" 2>&1 </dev/null &
  EARLY_L1_PID=$!
  say "== merge-stream: integration promotion touches engine/budgets; Layer-1 flip gate running in parallel (${EARLY_L1_DIR})"
}

# early_layer1_collect: wait for the parallel Layer-1 run; returns its exit code (0 when none was started).
early_layer1_collect() {
  [[ -n "$EARLY_L1_PID" ]] || return 0
  local rc=0
  wait "$EARLY_L1_PID" || rc=$?
  EARLY_L1_PID=""
  if (( rc == 0 )); then
    say "== merge-stream: early Layer-1 flip gate PASS (${EARLY_L1_DIR}/flip-gates.json)"
    return 0
  fi
  EARLY_L1_REASON="early Layer-1 flip gate (verify-flip-gates.sh --layer1) exited ${rc}; artifacts ${EARLY_L1_DIR}"
  return "$rc"
}

# early_layer1_abort: EXIT-trap teardown — never leave a Layer-1 run behind on a gate failure or early exit.
early_layer1_abort() {
  [[ -n "${EARLY_L1_PID:-}" ]] || return 0
  kill -TERM -- "-${EARLY_L1_PID}" 2>/dev/null || kill -TERM "$EARLY_L1_PID" 2>/dev/null || true
  wait "$EARLY_L1_PID" 2>/dev/null || true
  EARLY_L1_PID=""
}
