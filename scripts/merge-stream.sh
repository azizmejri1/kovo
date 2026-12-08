#!/usr/bin/env bash
# Merged-tree fast merge queue (`R2-03`, plans/claude_quality_2.md §3) + batched merge train (VELOCITY c).
#
# Merges a stream branch/commit onto a detached worktree at `<base>` (default: `main`), runs the
# fast (<60s) `scripts/worker-gate.sh` on the MERGED TREE (including docs/tests-only branches),
# fast-forwards `<base>` ONLY on PASS, and refuses merges while an external red-main lock file
# exists unless `--clear-red-lock` is passed and the merged tree passes.
#
# Warm merge slots: the merged tree is built in a fixed, reusable, `flock`-guarded worktree
# (`$KOVO_MERGE_SLOTS_DIR/<repo-key>/slot-<n>`) reset with `git checkout --detach -f <base>` +
# `git clean -ffdx -e /.kovo/` + an empty-`git status --porcelain` assertion, so `.kovo/tsc.tsbuildinfo`
# and the host NODE_COMPILE_CACHE stay warm across gates. All slots busy (or no `flock`) falls back
# to a throw-away `mktemp` worktree under ${TMPDIR:-/tmp}.
#
# Merge train (`--train <b1> <b2> ...`): every branch is classified in parallel (resolvable, not
# already in base, independent kernel review lane via `check-kernel-review.ts` — unreviewed
# confirmation-kernel branches are excluded as `TRAIN_SKIP_KERNEL`, never gated around), merged
# sequentially into the warm slot (conflicts ejected as `TRAIN_EJECT_CONFLICT`), and the merged tip
# is gated ONCE (worker-gate + kernel review on the merged range). PASS stamps `refs/notes/merge-gate`
# on the tip and fast-forwards `<base>` once. FAIL with >= 2 branches bisects (first half / second
# half, max depth ceil(log2 N) + 1), landing every green subset (each landing is its own stamped
# fast-forward) and ejecting offenders as `TRAIN_EJECT_FAILED` (every half is gated before it is
# landed or ejected, so a transient flake never ejects an untested branch). Prints
# `TRAIN_MERGED=... TRAIN_FAILED=... TRAIN_CONFLICT=... TRAIN_SKIP_KERNEL=...`; exits 0 only when
# every requested branch landed (or was already in base).
#
# Quiet output (default): progress, build, gate, and kernel-review output go to a log file OUTSIDE the
# repo (`$KOVO_MERGE_LOG_DIR`, default `${KOVO_STATE_DIR:-$KOVO_GATE_STATE_DIR or ~/.config/kovo}/merge-logs/`);
# only the final `merge-stream: <STATUS> (...)` line (plus `log=<path>`, and on failure the first failing
# test file + the last <= 15 log lines) reaches stdout/stderr. That final status line (with `elapsed=Ns`)
# is also appended to the log for telemetry collectors. `--verbose` restores full streaming.
#
# Usage:
#   scripts/merge-stream.sh <branch-or-commit> [options]
#   scripts/merge-stream.sh --train <b1> <b2> ... [options]
#   scripts/merge-stream.sh --clear-red-lock [--base <ref>]
#   scripts/merge-stream.sh --set-red-lock [reason]
#
# Options:
#   --base <ref>             Target base branch to merge onto (default: main)
#   --train                  Batched merge train: all positional args are branches, in order
#   --dry-run                Merge + run gate on merged tree, do NOT fast-forward base branch
#   --clear-red-lock         Waive the red-main lock observed at preflight (inode+content); removes it ONLY on PASS
#   --set-red-lock [reason]  Create external red-main lock file and exit 0
#   --gate-cmd <cmd>         Override gate command (default: bash scripts/worker-gate.sh)
#   --skip-ci-check          Skip querying GitHub Actions verify.yml status via gh
#   --skip-kernel-review     Skip independent kernel review lane check (unit tests only)
#   --no-ff                  Create a merge commit even if fast-forward is possible
#   --no-warm-slot           Use a throw-away mktemp worktree instead of a warm merge slot
#   --merge-lock <dir|off>   Merge lock taken AFTER the speculative pre-gate passes, only for the
#                            base compare + stamp + fast-forward (default: <git-common-dir>/kovo-dispatch-merge.lock)
#   --remote-gate <mode>     auto | local | <host> (default: auto for default gate outside CI, else local).
#                            auto asks scripts/pool-scheduler.mjs pick --job merge-gate; remote hosts run
#                            worker-gate.sh via git bundle + scp in an isolated remote worktree, fail-closed
#                            on non-zero exit, and auto-fallback to local if SSH is unreachable. A transient
#                            capacity wait (pool_saturated|insufficient_cores|insufficient_ram) re-picks every
#                            KOVO_MERGE_GATE_PLACE_POLL_SEC up to KOVO_MERGE_GATE_PLACE_WAIT_SEC, then gates locally;
#                            a remote gate renews its merge-gate lease every KOVO_MERGE_GATE_LEASE_RENEW_SEC.
#                            Explicit auto resolves to local at once under KOVO_POOL_OFF=1, or CI without KOVO_COMPUTE_POOL.
#   --full                   Force full gate (disables narrow-diff scoping via KOVO_GATE_FULL=1)
#   --integration            Integration promotion: an engine/budgets diff (as for `agents/c*-cutover*` refs) runs
#                            verify-flip-gates.sh --layer1 in parallel with the gate (scripts/lib/merge-early-layer1.sh)
#   --push                   After a PASS fast-forward of <base>: `git push origin <base>` (non-fatal warning
#                            on failure; the local landing stands). Never on --dry-run or a failed gate.
#   --sync-warm-farm         After a PASS fast-forward: `bash scripts/sync-warm-farm.sh --ref <base>` (blocking,
#                            incremental bundle; offline host / sync failure = non-fatal warning)
#   --json                   Emit machine-readable JSON summary to stdout
#   --verbose                Stream progress/gate output to the terminal (default: quiet, logged to a file)
#   -h, --help               Show usage
#
# Environment:
#   KOVO_GATE_STATE_DIR      Directory for main-red.lock (default: $HOME/.config/kovo)
#   KOVO_MERGE_GATE_CMD      Override default gate command
#   KOVO_MERGE_REMOTE_GATE   Override --remote-gate default (auto | local | <host>)
#   KOVO_REMOTE_REPO_DIR     Remote repo directory for remote-gate (default: ~/guardian-lab/repo)
#   KOVO_MERGE_GATE_PLACE_WAIT_SEC  Bounded wait for a remote placement on transient capacity waits (default: 120)
#   KOVO_MERGE_GATE_PLACE_POLL_SEC  Re-pick interval during that wait (default: 15)
#   KOVO_MERGE_GATE_LEASE_RENEW_SEC Merge-gate lease heartbeat while a remote gate runs (default: 60; TTL is 5 min)
#   KOVO_MERGE_SKIP_CI_CHECK Set to 1 to skip GitHub Actions verify.yml check
#   KOVO_MERGE_SKIP_KERNEL_REVIEW Set to 1 to skip kernel review lane check (unit tests only)
#   KOVO_MERGE_WARM_SLOTS    1 = always use warm slots, 0 = never; default auto (on when the gate
#                            command is the default worker-gate.sh and node_modules exists)
#   KOVO_MERGE_SLOTS_DIR     Warm slot root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/kovo/merge-slots)
#   KOVO_MERGE_SLOT_COUNT    Number of warm slots per repo (default: 2)
#   KOVO_GATE_FULL           Set to 1 to force full gate (disables narrow-diff scoping)
#   KOVO_TSC_CACHE_DIR       Host seed cache dir for incremental tsc (default: $HOME/.cache/kovo)
#   KOVO_TSC_CACHE_FILE      Host seed cache file override (default: $KOVO_TSC_CACHE_DIR/main.tsbuildinfo)
#   KOVO_GH_BIN              Override gh CLI binary (default: gh)
#   KOVO_TMPDIR              Preferred temp root when TMPDIR is unset/empty (default: $HOME/guardian-bench-tmp if writable)
#   KOVO_MERGE_STREAM_VERBOSE Set to 1 for --verbose (merge-queue-daemon sets it: it parses the full output)
#   KOVO_MERGE_LOG_DIR       Quiet-mode log dir (default: ${KOVO_STATE_DIR:-<gate state dir>}/merge-logs)
#   KOVO_MERGE_BASE_MOVED_RETRIES  Single-branch BASE_MOVED auto-retries (0|1, default 1; capped at 1)
#   KOVO_REF_LOCK_WAIT_SEC   Max wait for the ref-update flock (default: 10)
#   KOVO_MERGE_LOCK_DIR      Override --merge-lock (dir | off)
#   KOVO_MERGE_LOCK_WAIT_SEC Max wait for the merge lock after a PASSing pre-gate (default: 3600)
#   KOVO_MERGE_LOCK_HELD     Set to 1 when the caller already holds the merge lock (never re-acquired)
#   KOVO_DEFER_RED_LOCK_CLEAR With --clear-red-lock: bypass main-red.lock but leave it on disk (caller clears after push)
#   KOVO_NO_REMOTE_SYNC      Set to 1 to skip the post-landing scripts/sync-remote-main.mjs --async hook
#   KOVO_MERGE_AUTO_PUSH     Set to 1 for --push
#   KOVO_MERGE_AUTO_SYNC_FARM Set to 1 for --sync-warm-farm
#   KOVO_SYNC_WARM_FARM_BIN  Override the --sync-warm-farm script (default: scripts/sync-warm-farm.sh)
#   KOVO_WARM_FARM_HOST      Single host for --sync-warm-farm (unset: sync-warm-farm.sh --all-pool, every headless node)
#
# Concurrency (speculative pre-gate): the gate runs WITHOUT any serial lock (parallel merge-stream /
# merge-batch runs gate concurrently). Single-branch mode records SPEC_BASE (= `<base>` at start), merges
# + gates + kernel-reviews the stream on it lock-free, and reports any failure at once (zero lock
# contention). Only on PASS does it take the repo-wide merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`,
# the mkdir lock shared with scripts/kovo-dispatch.mjs; `--merge-lock <dir|off>`), then compares
# CURR_BASE = `<base>`:
#   - CURR_BASE == SPEC_BASE: stamp `refs/notes/merge-gate` + CAS fast-forward immediately (<1s);
#   - CURR_BASE != SPEC_BASE: re-exec ONCE while KEEPING the merge lock (same PID owns it) to re-merge
#     onto CURR_BASE and re-gate under the lock (never lands an ungated tree; lock-respecting peers
#     cannot move `<base>` again, so the retry converges).
# A merge lock already held by an ancestor process (e.g. kovo-dispatch wrapping this script) is
# inherited, never re-acquired (no self-deadlock). The CAS compare + ref update itself is additionally
# serialized by a short `flock` on `<git-common-dir>/kovo-ref-update.lock` (shared with
# scripts/merge-batch.mjs; held for milliseconds). After every successful fast-forward of `main`,
# `scripts/sync-remote-main.mjs --async` is fired-and-forgotten (skipped when KOVO_NO_REMOTE_SYNC=1 or
# the repo has no such script).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib/merge-early-layer1.sh
source "${SCRIPT_DIR}/lib/merge-early-layer1.sh"
INTEGRATION_PROMOTION=0
ORIG_ARGS=("$@")
MAX_BASE_MOVED_RETRIES=1
BASE_MOVED_RETRIES="${KOVO_MERGE_BASE_MOVED_RETRIES:-$MAX_BASE_MOVED_RETRIES}"
[[ "$BASE_MOVED_RETRIES" =~ ^[0-9]+$ ]] || BASE_MOVED_RETRIES="$MAX_BASE_MOVED_RETRIES"
(( BASE_MOVED_RETRIES <= MAX_BASE_MOVED_RETRIES )) || BASE_MOVED_RETRIES="$MAX_BASE_MOVED_RETRIES"
# Elapsed time survives a BASE_MOVED re-exec (internal; never set by callers).
RETRY_T0="${_KOVO_MERGE_STREAM_T0:-}"
unset _KOVO_MERGE_STREAM_T0
# Merge lock carried across a BASE_MOVED re-exec (internal; the exec keeps the owning PID).
MERGE_LOCK_CARRIED="${_KOVO_MERGE_LOCK_OWNED:-}"
unset _KOVO_MERGE_LOCK_OWNED
MERGE_LOCK_DIR="${KOVO_MERGE_LOCK_DIR:-}"
MERGE_LOCK_PATH=""   # resolved merge-lock directory ("" = disabled)
MERGE_LOCK_STATE=""  # "" (not held) | owned (we created it; released on exit) | inherited (caller holds it)
if [[ -n "$MERGE_LOCK_CARRIED" ]]; then
  MERGE_LOCK_PATH="$MERGE_LOCK_CARRIED"
  MERGE_LOCK_STATE="owned"
fi
# release_merge_lock: remove the merge lock ONLY when this process created it (never an inherited one).
release_merge_lock() {
  if [[ "$MERGE_LOCK_STATE" == "owned" && -n "$MERGE_LOCK_PATH" ]]; then
    rm -rf -- "$MERGE_LOCK_PATH" >/dev/null 2>&1 || true
  fi
  MERGE_LOCK_STATE=""
  return 0
}
# release_merge_gate_lease: release the merge-gate placement lease recorded by resolve_remote_gate_host
# (the $(...) subshell cannot set globals, so the leaseId round-trips via MERGE_GATE_LEASE_FILE).
# Idempotent; a missed release is still pruned by pool-leases once this PID ($$) exits.
release_merge_gate_lease() {
  stop_merge_gate_heartbeat
  [[ -n "${MERGE_GATE_LEASE_FILE:-}" && -f "$MERGE_GATE_LEASE_FILE" ]] || return 0
  local id=""
  id="$(head -n1 "$MERGE_GATE_LEASE_FILE" 2>/dev/null || true)"
  rm -f -- "$MERGE_GATE_LEASE_FILE" >/dev/null 2>&1 || true
  if [[ -n "$id" && -f "${POOL_SCHEDULER:-}" ]] && command -v node >/dev/null 2>&1; then
    node "$POOL_SCHEDULER" release --lease-id "$id" >/dev/null 2>&1 || true
  fi
  return 0
}
# start_merge_gate_heartbeat: while a remote gate runs, renew the merge-gate lease every
# KOVO_MERGE_GATE_LEASE_RENEW_SEC (default 60s; the lease TTL is 5 min, a remote gate 10-20 min) in a
# background loop. A lease that is gone (renew exit 3 / not_found) is logged once and the loop stops; the
# gate itself is never failed. stop_merge_gate_heartbeat (also run by release_merge_gate_lease, so every
# EXIT trap path) kills the loop and its sleep, so no loop outlives the gate.
MERGE_GATE_HEARTBEAT_PID=""
start_merge_gate_heartbeat() {
  stop_merge_gate_heartbeat
  local id="" every="${KOVO_MERGE_GATE_LEASE_RENEW_SEC:-60}"
  [[ "$every" =~ ^[1-9][0-9]*$ ]] || every=60
  [[ -n "${MERGE_GATE_LEASE_FILE:-}" && -f "$MERGE_GATE_LEASE_FILE" ]] && id="$(head -n1 "$MERGE_GATE_LEASE_FILE" 2>/dev/null || true)"
  [[ -n "$id" && -f "${POOL_SCHEDULER:-}" ]] || return 0
  (
    trap - EXIT
    set +e
    sp=""
    trap '[[ -n "$sp" ]] && kill "$sp" 2>/dev/null; exit 0' TERM INT HUP
    while kill -0 "$$" 2>/dev/null; do
      sleep "$every" & sp=$!
      wait "$sp"; sp=""
      out="$(node "$POOL_SCHEDULER" renew --lease-id "$id" 2>/dev/null)"; rc=$?
      if (( rc == 3 )) || [[ "$out" == *not_found* ]]; then
        echo "merge-stream: lease heartbeat stopped: lease ${id} not_found (expired or pruned); gate continues" >&2
        exit 0
      elif (( rc != 0 )); then
        echo "merge-stream: lease heartbeat renew failed lease=${id} rc=${rc}; retrying in ${every}s" >&2
      fi
    done
  ) >/dev/null &
  MERGE_GATE_HEARTBEAT_PID=$!
  return 0
}
stop_merge_gate_heartbeat() {
  [[ -n "${MERGE_GATE_HEARTBEAT_PID:-}" ]] || return 0
  kill "$MERGE_GATE_HEARTBEAT_PID" >/dev/null 2>&1 || true
  wait "$MERGE_GATE_HEARTBEAT_PID" >/dev/null 2>&1 || true
  MERGE_GATE_HEARTBEAT_PID=""
  return 0
}
# merge-gate placement lease handoff (see resolve_remote_gate_host); fixed before TMPDIR is rebound.
MERGE_GATE_LEASE_FILE="${TMPDIR:-/tmp}/kovo-merge-gate-lease.$$"
trap 'release_merge_gate_lease; release_merge_lock' EXIT
DEFAULT_GATE_CMD="bash scripts/worker-gate.sh"
BASE_REF="main"
STREAM_REF=""
TRAIN=0
TRAIN_REFS=()
DRY_RUN=0
CLEAR_RED_LOCK=0
SET_RED_LOCK=0
SET_RED_REASON=""
SKIP_CI_CHECK="${KOVO_MERGE_SKIP_CI_CHECK:-0}"
SKIP_KERNEL_REVIEW="${KOVO_MERGE_SKIP_KERNEL_REVIEW:-0}"
FORCE_FULL_GATE="${KOVO_GATE_FULL:-0}"
NO_FF=0
JSON_OUT=0
VERBOSE="${KOVO_MERGE_STREAM_VERBOSE:-0}"
[[ "$VERBOSE" == "1" ]] || VERBOSE=0
WARM_SLOTS_MODE="${KOVO_MERGE_WARM_SLOTS:-auto}"
REMOTE_GATE_MODE="${KOVO_MERGE_REMOTE_GATE:-}"
REMOTE_REPO_DIR="${KOVO_REMOTE_REPO_DIR:-}"
POOL_SCHEDULER="${KOVO_POOL_SCHEDULER_BIN:-${SCRIPT_DIR}/pool-scheduler.mjs}"
GATE_CMD="${KOVO_MERGE_GATE_CMD:-$DEFAULT_GATE_CMD}"
GH_BIN="${KOVO_GH_BIN:-gh}"
AUTO_PUSH="${KOVO_MERGE_AUTO_PUSH:-0}"
[[ "$AUTO_PUSH" == "1" ]] || AUTO_PUSH=0
AUTO_SYNC_FARM="${KOVO_MERGE_AUTO_SYNC_FARM:-0}"
[[ "$AUTO_SYNC_FARM" == "1" ]] || AUTO_SYNC_FARM=0
# Consumed: never let the gate, child tests, or hermetic temp-repo merge-streams inherit the opt-ins.
unset KOVO_MERGE_AUTO_PUSH KOVO_MERGE_AUTO_SYNC_FARM
HOOK_NOTES=""  # post_landing_hooks outcomes (` push=ok sync=offline`), appended to the PASS status line

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)
      BASE_REF="${2:?--base requires a branch/ref}"
      shift 2
      ;;
    --train)
      TRAIN=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --clear-red-lock)
      CLEAR_RED_LOCK=1
      shift
      ;;
    --set-red-lock)
      SET_RED_LOCK=1
      if [[ $# -ge 2 && "${2}" != -* ]]; then
        SET_RED_REASON="$2"
        shift 2
      else
        SET_RED_REASON="main marked red"
        shift
      fi
      ;;
    --gate-cmd)
      GATE_CMD="${2:?--gate-cmd requires a command}"
      shift 2
      ;;
    --skip-ci-check)
      SKIP_CI_CHECK=1
      shift
      ;;
    --skip-kernel-review)
      SKIP_KERNEL_REVIEW=1
      shift
      ;;
    --no-ff)
      NO_FF=1
      shift
      ;;
    --no-warm-slot)
      WARM_SLOTS_MODE=0
      shift
      ;;
    --merge-lock)
      MERGE_LOCK_DIR="${2:?--merge-lock requires a directory or 'off'}"
      shift 2
      ;;
    --merge-lock=*)
      MERGE_LOCK_DIR="${1#--merge-lock=}"
      shift
      ;;
    --remote-gate)
      REMOTE_GATE_MODE="${2:?--remote-gate requires auto|local|<host>}"
      shift 2
      ;;
    --remote-gate=*)
      REMOTE_GATE_MODE="${1#--remote-gate=}"
      shift
      ;;
    --full)
      FORCE_FULL_GATE=1
      shift
      ;;
    --integration)
      INTEGRATION_PROMOTION=1
      shift
      ;;
    --json)
      JSON_OUT=1
      shift
      ;;
    --push)
      AUTO_PUSH=1
      shift
      ;;
    --sync-warm-farm)
      AUTO_SYNC_FARM=1
      shift
      ;;
    --verbose)
      VERBOSE=1
      shift
      ;;
    -h|--help)
      sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d'
      exit 0
      ;;
    -*)
      echo "merge-stream: unknown option: $1" >&2
      exit 2
      ;;
    *)
      TRAIN_REFS+=("$1")
      shift
      ;;
  esac
done

if (( TRAIN == 0 )); then
  if (( ${#TRAIN_REFS[@]} > 1 )); then
    echo "merge-stream: unexpected extra positional argument: ${TRAIN_REFS[1]} (use --train for several branches)" >&2
    exit 2
  fi
  STREAM_REF="${TRAIN_REFS[0]:-}"
  TRAIN_REFS=()
elif (( ${#TRAIN_REFS[@]} == 0 )); then
  echo "merge-stream: --train requires at least one <branch> argument" >&2
  exit 2
else
  # De-duplicate while preserving order (a branch listed twice is merged once).
  _dedup=()
  for _r in "${TRAIN_REFS[@]}"; do
    _seen=0
    for _d in "${_dedup[@]}"; do [[ "$_d" == "$_r" ]] && { _seen=1; break; }; done
    (( _seen == 1 )) || _dedup+=("$_r")
  done
  TRAIN_REFS=("${_dedup[@]}")
  unset _dedup _r _d _seen
fi

if [[ -n "$REMOTE_GATE_MODE" ]]; then
  if [[ "$REMOTE_GATE_MODE" != "auto" && "$REMOTE_GATE_MODE" != "local" && ! "$REMOTE_GATE_MODE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; then
    echo "merge-stream: invalid --remote-gate value: '${REMOTE_GATE_MODE}' (expected auto|local|<host>)" >&2
    exit 2
  fi
fi

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "merge-stream: FAIL — not inside a git repository" >&2
  exit 2
}

_in_ci=0
[[ "${CI:-}" =~ ^(1|true|TRUE)$ || "${GITHUB_ACTIONS:-}" == "true" ]] && _in_ci=1
if [[ -z "$REMOTE_GATE_MODE" ]]; then
  if (( _in_ci )) || [[ "${KOVO_POOL_OFF:-}" == "1" || "$GATE_CMD" != "$DEFAULT_GATE_CMD" || ! -e "${REPO_ROOT}/node_modules" ]]; then
    REMOTE_GATE_MODE="local"
  else
    REMOTE_GATE_MODE="auto"
  fi
elif [[ "$REMOTE_GATE_MODE" == "auto" ]] \
  && { [[ "${KOVO_POOL_OFF:-}" == "1" ]] || { (( _in_ci )) && [[ -z "${KOVO_COMPUTE_POOL:-}" ]]; }; }; then
  # Explicit `auto` (merge-queue-daemon / merge-batch callers) resolves to local at once — zero pool picks,
  # SSH probes, or bounded placement wait — under KOVO_POOL_OFF=1, or in CI without an injected pool.
  echo "merge-stream: --remote-gate auto -> local ($( (( _in_ci )) && echo CI || echo KOVO_POOL_OFF=1 ))" >&2
  REMOTE_GATE_MODE="local"
fi
unset _in_ci

STATE_DIR="${KOVO_GATE_STATE_DIR:-${HOME}/.config/kovo}"
LOCK_FILE="${STATE_DIR}/main-red.lock"
# ci-auto-heal's per-run classifications (default: same dir as main-red.lock, as ci-auto-heal does).
CI_HEAL_STATE_DIR="${KOVO_CI_HEAL_STATE_DIR:-$STATE_DIR}"

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  printf '%s' "$s"
}

json_str_array() {
  local out="" item
  for item in "$@"; do
    out+="${out:+,}\"$(json_escape "$item")\""
  done
  printf '[%s]' "$out"
}

# Final-result file descriptors: the real stdout/stderr even after quiet mode redirects fd 1/2 to
# MERGE_LOG (setup_quiet_log). Progress output keeps using fd 1/2 and therefore lands in the log.
OUT_FD=1
ERR_FD=2
MERGE_LOG=""

setup_quiet_log() {
  local label="$1" log_dir
  (( VERBOSE == 0 )) || return 0
  log_dir="${KOVO_MERGE_LOG_DIR:-${KOVO_STATE_DIR:-${STATE_DIR}}/merge-logs}"
  mkdir -p "$log_dir" 2>/dev/null || return 0
  find "$log_dir" -maxdepth 1 -name '*.log' -type f -mtime +14 -delete 2>/dev/null || true
  label="$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-80)"
  # A BASE_MOVED re-exec keeps the PID: suffix its log so the first attempt's log is never truncated.
  MERGE_LOG="${log_dir%/}/${label:-merge}-$(date -u +%Y%m%dT%H%M%SZ)-$$${RETRY_T0:+-retry}.log"
  : >"$MERGE_LOG" 2>/dev/null || { MERGE_LOG=""; return 0; }
  chmod 600 "$MERGE_LOG" 2>/dev/null || true
  exec {OUT_FD}>&1 {ERR_FD}>&2
  exec >>"$MERGE_LOG" 2>&1
}

# failure_digest: first failing test file + last <= 15 non-empty log lines (quiet mode only).
failure_digest() {
  [[ -n "$MERGE_LOG" && -s "$MERGE_LOG" ]] || return 0
  local first
  first="$(grep -E 'not ok|✖|FAIL|failed' "$MERGE_LOG" 2>/dev/null | grep -oE 'tests/[A-Za-z0-9_./-]+\.test\.(ts|mjs|js)' | head -1 || true)"
  [[ -n "$first" ]] && printf '  first-failing-test: %s\n' "$first"
  grep -v -E '^[[:space:]]*$' "$MERGE_LOG" 2>/dev/null | tail -n 15 | cut -c1-240 | sed 's/^/  | /' || true
}

log_suffix() {
  [[ -n "$MERGE_LOG" ]] && printf ', log=%s' "$MERGE_LOG"
  return 0
}

# log_status_line <line>: also append the final `merge-stream: <STATUS> (... elapsed=Ns)` line to
# MERGE_LOG so telemetry collectors reading merge-logs/*.log see the exact status + elapsed time.
# Called AFTER failure_digest so the digest tail never echoes the status line back.
log_status_line() {
  [[ -n "$MERGE_LOG" ]] || return 0
  printf '%s\n' "$1" >>"$MERGE_LOG" 2>/dev/null || true
}

join_csv() {
  local IFS=','
  printf '%s' "$*"
}

# Progress lines: stdout in human mode (backwards compatible), stderr in --json mode.
say() {
  if (( JSON_OUT == 1 || TRAIN == 1 )); then printf '%s\n' "$*" >&2; else printf '%s\n' "$*"; fi
}

emit_result() {
  local status="$1"
  local ok="$2"
  local reason="$3"
  local old_sha="$4"
  local new_sha="$5"
  local elapsed="$6"
  local lock_cleared="$7"
  local status_line
  if [[ "$ok" == "true" ]]; then
    status_line="$(printf 'merge-stream: %s (base=%s %s..%s, stream=%s, elapsed=%ss%s%s%s)' \
      "$status" "$BASE_REF" "${old_sha:0:8}" "${new_sha:0:8}" "${STREAM_REF:-$BASE_REF}" "$elapsed" \
      "$([[ "$lock_cleared" == "true" ]] && echo ', red-lock=cleared' || echo '')" "${HOOK_NOTES// /, }" "$(log_suffix)")"
  else
    status_line="$(printf 'merge-stream: %s — %s (base=%s %s, stream=%s, elapsed=%ss%s)' \
      "$status" "$reason" "$BASE_REF" "${old_sha:0:8}" "${STREAM_REF:-$BASE_REF}" "$elapsed" "$(log_suffix)")"
  fi
  if (( JSON_OUT == 1 )); then
    printf '{"ok":%s,"status":"%s","base":"%s","stream":"%s","oldSha":"%s","newSha":"%s","dryRun":%s,"redLockFile":"%s","redLockCleared":%s,"elapsedSeconds":%s,"reason":"%s","log":"%s"}\n' \
      "$ok" \
      "$(json_escape "$status")" \
      "$(json_escape "$BASE_REF")" \
      "$(json_escape "$STREAM_REF")" \
      "$(json_escape "$old_sha")" \
      "$(json_escape "$new_sha")" \
      "$([[ $DRY_RUN -eq 1 ]] && echo true || echo false)" \
      "$(json_escape "$LOCK_FILE")" \
      "$lock_cleared" \
      "$elapsed" \
      "$(json_escape "$reason")" \
      "$(json_escape "$MERGE_LOG")" >&"$OUT_FD"
    if [[ "$ok" != "true" && -n "$MERGE_LOG" ]]; then failure_digest >&"$ERR_FD"; fi
  elif [[ "$ok" == "true" ]]; then
    printf '%s\n' "$status_line" >&"$OUT_FD"
  else
    {
      printf '%s\n' "$status_line"
      failure_digest
    } >&"$ERR_FD"
  fi
  log_status_line "$status_line"
}

t0="$(date +%s)"
[[ "$RETRY_T0" =~ ^[0-9]+$ ]] && t0="$RETRY_T0"

if (( SET_RED_LOCK == 1 )); then
  mkdir -p "$STATE_DIR"
  base_sha_now="$(git -C "$REPO_ROOT" rev-parse --verify "${BASE_REF}^{commit}" 2>/dev/null || echo unknown)"
  printf 'locked_at=%s\nbase=%s\nsha=%s\nreason=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$BASE_REF" "$base_sha_now" "$SET_RED_REASON" >"$LOCK_FILE"
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "LOCKED_RED" "true" "$SET_RED_REASON" "$base_sha_now" "$base_sha_now" "$elapsed" "false"
  exit 0
fi

if (( TRAIN == 0 )) && [[ -z "$STREAM_REF" && "$CLEAR_RED_LOCK" -eq 0 ]]; then
  echo "merge-stream: missing <branch-or-commit> argument (use --help for usage)" >&2
  exit 2
fi

BASE_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "refs/heads/${BASE_REF}^{commit}" 2>/dev/null || git -C "$REPO_ROOT" rev-parse --verify "${BASE_REF}^{commit}" 2>/dev/null || true)"
if [[ -z "$BASE_SHA" ]]; then
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "FAIL" "false" "base ref '${BASE_REF}' not found" "" "" "$elapsed" "false"
  exit 2
fi

if [[ -n "$STREAM_REF" ]]; then
  STREAM_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${STREAM_REF}^{commit}" 2>/dev/null || true)"
  if [[ -z "$STREAM_SHA" ]]; then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "FAIL" "false" "stream ref '${STREAM_REF}' not found" "$BASE_SHA" "" "$elapsed" "false"
    exit 2
  fi
else
  STREAM_SHA="$BASE_SHA"
fi

# Quiet mode: from here on progress/gate output goes to MERGE_LOG; final results use OUT_FD/ERR_FD.
if (( TRAIN == 1 )); then
  setup_quiet_log "train-${#TRAIN_REFS[@]}-${TRAIN_REFS[0]}"
else
  setup_quiet_log "${STREAM_REF:-${BASE_REF}-clear-red-lock}"
fi

# ci_local_green_timeout <runId> <runAttempt>: exit 0 iff ci-auto-heal classified this exact run
# attempt LOCAL_GREEN_CI_TIMEOUT (a pure GHA timeout whose timed-out test files all pass locally).
ci_local_green_timeout() {
  node -e '
    try {
      const s = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
      const c = s && s.runs && s.runs[process.argv[2]] && s.runs[process.argv[2]].classification;
      process.exit(c && c.status === "LOCAL_GREEN_CI_TIMEOUT" && Number(c.runAttempt) === Number(process.argv[3]) ? 0 : 1);
    } catch { process.exit(1) }
  ' "${CI_HEAL_STATE_DIR}/ci-heal-state.json" "$1" "$2" 2>/dev/null
}

# 0. Query GitHub Actions verify.yml status on BASE_REF and auto-set main-red.lock on failure.
#    (Identical for single-branch and --train mode.) Never lock on a GHA-only timeout whose test files
#    pass locally: an unclassified failed run is first classified by `ci-auto-heal.mjs --check`.
if [[ "$CLEAR_RED_LOCK" -eq 0 && "$SKIP_CI_CHECK" != "1" ]]; then
  if command -v "$GH_BIN" >/dev/null 2>&1 || [[ -x "$GH_BIN" ]]; then
    set +e
    ci_raw="$("$GH_BIN" run list --workflow verify.yml --branch "$BASE_REF" --event push --limit 10 --json conclusion,status,databaseId,headSha,createdAt,attempt 2>/dev/null)"
    ci_rc=$?
    set -e
    if (( ci_rc == 0 )) && [[ -n "$ci_raw" ]]; then
      # Stale-SHA guard: judge the current HEAD's newest non-cancelled run when one exists, else the
      # newest non-cancelled run overall. A queued/in_progress run for HEAD (or any newer commit)
      # supersedes an older failed run, so main is never re-locked on an already-fixed commit.
      ci_parsed="$(node -e '
        try {
          const runs = JSON.parse(process.argv[1]);
          if (Array.isArray(runs)) {
            const live = runs.filter((r) => r && r.conclusion !== "cancelled" && r.conclusion !== "skipped");
            live.sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
            const r = live.find((x) => x.headSha && x.headSha === process.argv[2]) || live[0];
            const attempt = r && Number.isInteger(Number(r.attempt)) && Number(r.attempt) >= 1 ? Number(r.attempt) : 1;
            if (r) console.log(`${r.status === "completed" ? r.conclusion || "" : ""}|${r.status || ""}|${r.databaseId || ""}|${r.headSha || ""}|${attempt}`);
          }
        } catch {}
      ' "$ci_raw" "$BASE_SHA" 2>/dev/null || true)"
      if [[ -n "$ci_parsed" ]]; then
        IFS='|' read -r ci_conclusion ci_status ci_run_id ci_head_sha ci_attempt <<< "$ci_parsed"
        # Never stamp the current BASE_SHA from an older failed run: when the failed run's headSha is a
        # strict ancestor of BASE_SHA (a newer commit has no run yet / fixed it), do not lock. The lock
        # records the failed run's own headSha (fallback BASE_SHA when gh omits it) and is written
        # atomically (tmp + mv) with structured failed_jobs=/failed_tests= (repair dispatch) so readers never see a partial file.
        ci_stale=0
        if [[ -n "$ci_head_sha" && "$ci_head_sha" != "$BASE_SHA" ]] \
          && git -C "$REPO_ROOT" merge-base --is-ancestor "$ci_head_sha" "$BASE_SHA" 2>/dev/null; then
          ci_stale=1
        fi
        ci_local_green=0
        if [[ "$ci_conclusion" == "failure" ]] && (( ci_stale == 0 )) && [[ "$ci_run_id" =~ ^[0-9]+$ ]]; then
          if ! ci_local_green_timeout "$ci_run_id" "${ci_attempt:-1}" && [[ -f "${SCRIPT_DIR}/ci-auto-heal.mjs" ]]; then
            # Not yet classified: let ci-auto-heal (the single classifier) re-run timed-out files locally.
            KOVO_GATE_STATE_DIR="$STATE_DIR" KOVO_CI_HEAL_STATE_DIR="$CI_HEAL_STATE_DIR" KOVO_GH_BIN="$GH_BIN" \
              node "${SCRIPT_DIR}/ci-auto-heal.mjs" --check --json --root "$REPO_ROOT" --branch "$BASE_REF" >/dev/null 2>&1 || true
          fi
          ci_local_green_timeout "$ci_run_id" "${ci_attempt:-1}" && ci_local_green=1
        fi
        if (( ci_local_green == 1 )); then
          echo "merge-stream: notice — CI run #${ci_run_id} failed only on GHA timeouts whose test files pass locally (LOCAL_GREEN_CI_TIMEOUT); not locking main" >&2
          if [[ -f "$LOCK_FILE" ]] && grep -Eq "^reason=CI [^ ]+ run #${ci_run_id} concluded" "$LOCK_FILE" 2>/dev/null; then
            rm -f -- "$LOCK_FILE"
          fi
        elif [[ "$ci_conclusion" == "failure" ]] && (( ci_stale == 0 )); then
          mkdir -p "$STATE_DIR"; ci_lock_tmp="${LOCK_FILE}.tmp.$$"
          ci_reason="CI verify.yml run #${ci_run_id:-unknown} concluded failure on ${BASE_REF}"
          printf 'locked_at=%s\nbase=%s\nsha=%s\nreason=%s\nsource=ci_check\n' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$BASE_REF" "${ci_head_sha:-$BASE_SHA}" "$ci_reason" >"$ci_lock_tmp"
          node "${SCRIPT_DIR}/lib/merge-train-queue.mjs" red-lock-fields --run "${ci_run_id:-}" --gh "$GH_BIN" >>"$ci_lock_tmp" || true
          mv -f -- "$ci_lock_tmp" "$LOCK_FILE"
        elif [[ "$ci_conclusion" == "failure" ]]; then
          echo "merge-stream: notice — ignoring failed CI run #${ci_run_id:-unknown} on older commit ${ci_head_sha:0:8} (ancestor of ${BASE_SHA:0:8})" >&2
        fi
      fi
    else
      echo "merge-stream: notice — skipping CI check (gh unavailable/offline or no GitHub remote for '${BASE_REF}')" >&2
    fi
  else
    echo "merge-stream: notice — skipping CI check ('${GH_BIN}' not found)" >&2
  fi
fi

# red_lock_identity: "<inode>:<sha256>" of main-red.lock, or empty when absent / unreadable.
red_lock_identity() {
  [[ -f "$LOCK_FILE" ]] || return 0
  local ino sum
  ino="$(stat -c %i "$LOCK_FILE" 2>/dev/null || stat -f %i "$LOCK_FILE" 2>/dev/null || true)"
  sum="$( { sha256sum "$LOCK_FILE" 2>/dev/null || shasum -a 256 "$LOCK_FILE" 2>/dev/null || true; } | awk '{print $1}')"
  if [[ -n "$ino" && -n "$sum" ]]; then printf '%s:%s' "$ino" "$sum"; fi
}
# BH20-02 parity with merge-batch.mjs isWaivedRedLock: --clear-red-lock waives ONLY the exact lock
# (inode + content) observed at preflight. A lock created or rewritten later (CI failure, ci-auto-heal,
# --set-red-lock while the gate ran) is never waived and never removed.
WAIVED_RED_LOCK=""
if (( CLEAR_RED_LOCK == 1 )); then WAIVED_RED_LOCK="$(red_lock_identity)"; fi
red_lock_waived() { [[ -n "$WAIVED_RED_LOCK" && "$(red_lock_identity)" == "$WAIVED_RED_LOCK" ]]; }
# red_lock_present: main-red.lock blocks this run unless it is the exact lock waived at preflight.
red_lock_present() { [[ -f "$LOCK_FILE" ]] && ! red_lock_waived; }
red_lock_summary() { tr '\n' '; ' <"$LOCK_FILE" 2>/dev/null | sed 's/; $//'; }

# red_lock_auto_clear: a CI-sourced main-red.lock (source=ci_check|ci_auto_heal) is stale once verify.yml
# concluded success on a newer descendant of the locked sha (origin/<base>, BASE_SHA) or, when those have no
# completed run, on the locked sha itself (re-run). The newest completed run of the first candidate decides.
# Fail-safe: SKIP_CI_CHECK, gh missing/erroring, unparsable output, a manual lock, a lock rewritten while gh
# was queried, or any non-success verdict keeps the lock (BLOCKED_RED_MAIN below).
red_lock_auto_clear() {
  [[ "$SKIP_CI_CHECK" != "1" ]] && red_lock_present || return 1
  local ident src locked c cands="" origin_sha ci_runs verdict run_id run_sha msg
  ident="$(red_lock_identity)"
  src="$(sed -n 's/^source=//p' "$LOCK_FILE" 2>/dev/null | head -n 1)"
  [[ "$src" == "ci_check" || "$src" == "ci_auto_heal" ]] || return 1
  locked="$(sed -n 's/^sha=//p' "$LOCK_FILE" 2>/dev/null | head -n 1)"
  [[ "$locked" =~ ^[0-9a-f]{7,64}$ ]] || return 1
  { command -v "$GH_BIN" >/dev/null 2>&1 || [[ -x "$GH_BIN" ]]; } || return 1
  ci_runs="$("$GH_BIN" run list --workflow verify.yml --branch "$BASE_REF" --limit 5 --json headSha,conclusion,databaseId 2>/dev/null)" \
    || return 1
  origin_sha="$(git -C "$REPO_ROOT" rev-parse --verify -q "refs/remotes/origin/${BASE_REF}^{commit}" 2>/dev/null || true)"
  for c in "$origin_sha" "$BASE_SHA"; do
    if [[ -n "$c" && "$c" != "$locked"* ]] && git -C "$REPO_ROOT" merge-base --is-ancestor "$locked" "$c" 2>/dev/null; then
      cands+="${cands:+,}${c}"
    fi
  done
  cands+="${cands:+,}${locked}"
  verdict="$(node -e '
    const runs = JSON.parse(process.argv[1]);
    if (!Array.isArray(runs)) process.exit(1);
    const done = runs.filter((r) => r && typeof r.headSha === "string" && r.conclusion
      && r.conclusion !== "cancelled" && r.conclusion !== "skipped");
    for (const c of process.argv[2].split(",")) {
      const r = done.find((x) => x.headSha.startsWith(c));
      if (!r) continue;
      if (r.conclusion !== "success" || !/^[0-9]+$/.test(String(r.databaseId))) process.exit(1);
      console.log(`${r.databaseId}|${r.headSha}`);
      process.exit(0);
    }
    process.exit(1);
  ' "$ci_runs" "$cands" 2>/dev/null)" || return 1
  IFS='|' read -r run_id run_sha <<<"$verdict"
  [[ "$run_id" =~ ^[0-9]+$ && -n "$run_sha" && "$(red_lock_identity)" == "$ident" ]] || return 1
  rm -f -- "$LOCK_FILE"
  msg="merge-stream: AUTO_CLEARED_RED_LOCK — CI verify.yml run #${run_id} succeeded on ${run_sha}"
  echo "$msg" >&2
  if [[ "$ERR_FD" != "2" ]]; then echo "$msg" >&"$ERR_FD"; fi
}

# 1. External red-main lock check (blocks ALL merges until resolved and re-verified with --clear-red-lock).
#    A CI-sourced lock refuted by a green verify.yml run is auto-cleared first (red_lock_auto_clear).
red_lock_auto_clear || true
if red_lock_present; then
  lock_summary="$(red_lock_summary)"
  elapsed=$(( $(date +%s) - t0 ))
  if (( TRAIN == 1 )); then
    STREAM_REF="$(join_csv "${TRAIN_REFS[@]}")"
  fi
  emit_result "BLOCKED_RED_MAIN" "false" "main is locked red (${LOCK_FILE}: ${lock_summary}); fix base and re-run with --clear-red-lock" "$BASE_SHA" "$BASE_SHA" "$elapsed" "false"
  exit 1
fi

# 2. Protect /tmp tmpfs by defaulting TMPDIR to a per-run subdir under
#    ${KOVO_TMPDIR:-$HOME/guardian-bench-tmp} when TMPDIR is unset/empty,
#    bridged via a short /tmp/kt-XXXX symlink whenever the real path exceeds 24 bytes
#    so Linux AF_UNIX sun_path (108-byte cap) stays short while bytes live on disk.
RUN_TMPDIR=""
RUN_TMPDIR_LINK=""
WORKTREE_DIR=""
WORKTREE_IS_SLOT=0
SLOT_FD=""
EPHEMERAL_WORKTREES=()
cleanup() {
  local wt
  for wt in "${EPHEMERAL_WORKTREES[@]}"; do
    if [[ -n "$wt" && -e "$wt" ]]; then
      git -C "$REPO_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || true
      rm -rf "$wt" >/dev/null 2>&1 || true
    fi
  done
  if (( ${#EPHEMERAL_WORKTREES[@]} > 0 )); then
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
  fi
  if (( WORKTREE_IS_SLOT == 1 )) && [[ -n "${WORKTREE_DIR:-}" && -e "$WORKTREE_DIR" ]]; then
    # Warm slot: keep the worktree (and its .kovo/ caches); only drop an in-progress merge.
    git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || true
  fi
  if [[ -n "${RUN_TMPDIR_LINK:-}" && ( -L "$RUN_TMPDIR_LINK" || -e "$RUN_TMPDIR_LINK" ) ]]; then
    rm -f "$RUN_TMPDIR_LINK" >/dev/null 2>&1 || true
  fi
  if [[ -n "${RUN_TMPDIR:-}" && -e "$RUN_TMPDIR" ]]; then
    rm -rf "$RUN_TMPDIR" >/dev/null 2>&1 || true
  fi
}
trap 'early_layer1_abort; cleanup; release_merge_gate_lease; release_merge_lock' EXIT

if [[ -z "${TMPDIR:-}" ]]; then
  _kovo_tmp_base="${KOVO_TMPDIR:-${HOME:+${HOME}/guardian-bench-tmp}}"
  if [[ -n "$_kovo_tmp_base" && -d "$_kovo_tmp_base" && -w "$_kovo_tmp_base" ]]; then
    if _kovo_tmp_abs="$(cd "$_kovo_tmp_base" 2>/dev/null && pwd)"; then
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

# ---------------------------------------------------------------------------------------------
# Worktree helpers (warm slots + mktemp fallback)
# ---------------------------------------------------------------------------------------------

# Reuse node_modules when present in the repo checkout (gitignored; avoids slow npm ci).
link_node_modules() {
  local wt="$1" target
  if [[ -e "${REPO_ROOT}/node_modules" && ! -e "${wt}/node_modules" && ! -L "${wt}/node_modules" ]]; then
    target="$(readlink -f "${REPO_ROOT}/node_modules" 2>/dev/null || echo "${REPO_ROOT}/node_modules")"
    ln -s "$target" "${wt}/node_modules"
  fi
  if [[ -e "${REPO_ROOT}/worker/node_modules" && -d "${wt}/worker" && ! -e "${wt}/worker/node_modules" && ! -L "${wt}/worker/node_modules" ]]; then
    target="$(readlink -f "${REPO_ROOT}/worker/node_modules" 2>/dev/null || echo "${REPO_ROOT}/worker/node_modules")"
    ln -s "$target" "${wt}/worker/node_modules"
  fi
}

REPO_COMMON_DIR="$(git -C "$REPO_ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
REPO_COMMON_DIR="$(readlink -f "$REPO_COMMON_DIR" 2>/dev/null || echo "$REPO_COMMON_DIR")"

warm_slots_enabled() {
  case "$WARM_SLOTS_MODE" in
    1|on|true|yes) ;;
    0|off|false|no) return 1 ;;
    *)
      # auto: only for the real gate (custom --gate-cmd callers keep throw-away worktrees).
      [[ "$GATE_CMD" == "$DEFAULT_GATE_CMD" && -e "${REPO_ROOT}/node_modules" ]] || return 1
      ;;
  esac
  command -v flock >/dev/null 2>&1 || return 1
  [[ -n "$REPO_COMMON_DIR" ]] || return 1
  return 0
}

# Is <dir> a worktree of THIS repository?
slot_belongs_to_repo() {
  local dir="$1" common
  [[ -e "$dir/.git" ]] || return 1
  common="$(git -C "$dir" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || return 1
  common="$(readlink -f "$common" 2>/dev/null || echo "$common")"
  [[ "$common" == "$REPO_COMMON_DIR" ]]
}

# Status must be empty after reset (`.kovo/` caches are tolerated when a repo does not ignore them).
slot_is_clean() {
  local dir="$1" porcelain
  porcelain="$(git -C "$dir" status --porcelain 2>/dev/null)" || return 1
  porcelain="$(printf '%s\n' "$porcelain" | grep -v -E '^\?\? \.kovo/$' | grep -v '^$' || true)"
  [[ -z "$porcelain" ]]
}

# Reset a worktree to <sha>: abort merges, force checkout, clean EVERYTHING except .kovo/ caches,
# then assert a clean status and re-link node_modules. Works for slots and mktemp worktrees.
reset_worktree() {
  local dir="$1" sha="$2"
  git -C "$dir" merge --abort >/dev/null 2>&1 || true
  git -C "$dir" checkout --quiet --detach -f "$sha" >/dev/null 2>&1 || return 1
  git -C "$dir" clean -ffdxq -e /.kovo/ >/dev/null 2>&1 || return 1
  slot_is_clean "$dir" || return 1
  link_node_modules "$dir"
}

prune_stale_slot_namespaces() {
  local root="$1" ns recorded
  [[ -d "$root" ]] || return 0
  for ns in "$root"/*/; do
    ns="${ns%/}"
    [[ -f "$ns/.repo" ]] || continue
    recorded="$(head -1 "$ns/.repo" 2>/dev/null || true)"
    if [[ -n "$recorded" && ! -d "$recorded" ]]; then
      rm -rf "$ns" >/dev/null 2>&1 || true
    fi
  done
}

# acquire_warm_slot <sha>: sets WORKTREE_DIR + WORKTREE_IS_SLOT=1 and holds an exclusive flock on
# the slot lockfile for the life of this process. Returns 1 when every slot is busy/unusable.
acquire_warm_slot() {
  local sha="$1"
  local root="${KOVO_MERGE_SLOTS_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/kovo/merge-slots}"
  local count="${KOVO_MERGE_SLOT_COUNT:-2}"
  [[ "$count" =~ ^[1-9][0-9]*$ ]] || count=2
  local key name ns i dir fd
  key="$(printf '%s' "$REPO_COMMON_DIR" | sha256sum 2>/dev/null | cut -c1-12)"
  [[ -n "$key" ]] || return 1
  name="$(basename "$(dirname "$REPO_COMMON_DIR")" | tr -c 'A-Za-z0-9._\n-' '_')"
  ns="${root%/}/${name}-${key}"
  mkdir -p "$ns" 2>/dev/null || return 1
  prune_stale_slot_namespaces "${root%/}"
  mkdir -p "$ns" 2>/dev/null || return 1
  printf '%s\n' "$REPO_COMMON_DIR" >"$ns/.repo" 2>/dev/null || return 1

  for (( i = 1; i <= count; i++ )); do
    dir="$ns/slot-$i"
    exec {fd}>"$ns/slot-$i.lock" || continue
    if ! flock -n "$fd"; then
      exec {fd}>&-
      continue
    fi
    if [[ -e "$dir" ]] && slot_belongs_to_repo "$dir" && reset_worktree "$dir" "$sha"; then
      SLOT_FD="$fd"; WORKTREE_DIR="$dir"; WORKTREE_IS_SLOT=1
      say "== merge-stream: reusing warm merge slot ${dir}"
      return 0
    fi
    # Missing, foreign, or unrecoverably dirty: recreate from scratch.
    if [[ -e "$dir" ]]; then
      git -C "$REPO_ROOT" worktree remove --force "$dir" >/dev/null 2>&1 || true
      rm -rf "$dir" >/dev/null 2>&1 || true
    fi
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
    if git -C "$REPO_ROOT" worktree add --quiet --detach "$dir" "$sha" >/dev/null 2>&1 \
      && reset_worktree "$dir" "$sha"; then
      SLOT_FD="$fd"; WORKTREE_DIR="$dir"; WORKTREE_IS_SLOT=1
      say "== merge-stream: created warm merge slot ${dir}"
      return 0
    fi
    exec {fd}>&-
  done
  return 1
}

acquire_worktree() {
  local sha="$1"
  if warm_slots_enabled && acquire_warm_slot "$sha"; then
    return 0
  fi
  WORKTREE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-merge-stream-XXXXXX")"
  WORKTREE_IS_SLOT=0
  EPHEMERAL_WORKTREES+=("$WORKTREE_DIR")
  git -C "$REPO_ROOT" worktree add --quiet --detach "$WORKTREE_DIR" "$sha"
  link_node_modules "$WORKTREE_DIR"
}

# ---------------------------------------------------------------------------------------------
# Gate / review / stamp / fast-forward primitives (shared by single-branch and --train)
# ---------------------------------------------------------------------------------------------

# gate_scope_fast_test_mode <base_sha>: classify the merged tree's gate scope BEFORE any build by
# asking worker-gate.sh for its own fail-closed plan (`--print-plan`), so build decisions and the
# gate can never disagree. Prints the plan's fastTestMode (`full` | `scoped` | `skip`); prints
# `full` whenever the plan cannot be resolved (custom --gate-cmd, missing script, parse error).
gate_scope_fast_test_mode() {
  local base_sha="$1" plan_json=""
  if [[ "$GATE_CMD" != "$DEFAULT_GATE_CMD" || ! -f "${WORKTREE_DIR}/scripts/worker-gate.sh" ]]; then
    echo full
    return 0
  fi
  plan_json="$(
    cd "$WORKTREE_DIR" && \
      KOVO_GATE_BASE_REF="$base_sha" KOVO_CONTRACT_BASE="$base_sha" \
      KOVO_GATE_FULL="$([[ "$FORCE_FULL_GATE" == "1" ]] && echo 1 || echo 0)" \
      bash scripts/worker-gate.sh --print-plan 2>/dev/null
  )" || plan_json=""
  PLAN_JSON="$plan_json" node -e '
    try {
      const p = JSON.parse(process.env.PLAN_JSON || "")
      const m = p && p.fastTestMode
      process.stdout.write(m === "skip" || m === "scoped" || m === "full" ? m : "full")
    } catch { process.stdout.write("full") }
  ' 2>/dev/null || echo full
}

# Frontend/SSR bundle inputs: a merged diff touching any of these must rebuild build/.
UI_BUILD_INPUT_RE='^src/(components|routes|styles|root\.tsx|app\.css|entry\.|findings-view)|^(vite|react-router|tsconfig)\.config|^package\.json'

# prepare_build <base_sha> <merged_sha>: build/ before worker-gate.sh so parallel Playwright suites
# never race on `npm run build`. Runs AFTER scope classification:
#   - rebuild only when the merged diff touches frontend/SSR build inputs (UI_BUILD_INPUT_RE);
#   - otherwise symlink REPO_ROOT/build when it exists;
#   - when REPO_ROOT/build is missing, build only if the gate will actually run suites
#     (fastTestMode full/scoped) — narrow non-code diffs (fastTestMode=skip) NEVER run `vite build`.
# REPO_ROOT/build is reused only when its build/.kovo-build-sha stamp matches base_sha (equal, or an
# ancestor with no UI/SSR build inputs changed since); an unstamped/stale root build is never linked.
# A fresh worktree build is stamped with merged_sha. Returns the build exit code.
BUILD_STAMP_NAME=".kovo-build-sha"

# build_stamp_matches <build_dir> <sha>: the bundle in <build_dir> is valid for <sha>.
build_stamp_matches() {
  local dir="$1" sha="$2" stamp=""
  stamp="$(head -n1 -- "${dir}/${BUILD_STAMP_NAME}" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "$stamp" =~ ^[0-9a-f]{40}$ ]] || return 1
  [[ "$stamp" == "$sha" ]] && return 0
  git -C "$REPO_ROOT" merge-base --is-ancestor "$stamp" "$sha" 2>/dev/null || return 1
  ! git -C "$REPO_ROOT" diff --name-only "${stamp}..${sha}" 2>/dev/null | grep -Eq "$UI_BUILD_INPUT_RE"
}

prepare_build() {
  local base_sha="$1" merged_sha="$2" need_build=0 build_rc=0 build_target fast_mode="full" have_root_build=0
  if [[ -f "${WORKTREE_DIR}/package.json" && -e "${WORKTREE_DIR}/node_modules" && ! -e "${WORKTREE_DIR}/build" ]]; then
    fast_mode="$(gate_scope_fast_test_mode "$base_sha")"
    if [[ -f "${REPO_ROOT}/build/server/server.js" && -d "${REPO_ROOT}/build/client" ]]; then
      if build_stamp_matches "${REPO_ROOT}/build" "$base_sha"; then
        have_root_build=1
      elif (( JSON_OUT == 0 )); then
        echo "== merge-stream: not reusing ${REPO_ROOT}/build (${BUILD_STAMP_NAME} missing or stale vs ${base_sha:0:8})"
      fi
    fi
    if [[ "$merged_sha" != "$base_sha" ]] \
      && git -C "$WORKTREE_DIR" diff --name-only "$base_sha..$merged_sha" | grep -Eq "$UI_BUILD_INPUT_RE"; then
      need_build=1
    elif (( have_root_build == 0 )) && [[ "$fast_mode" != "skip" ]]; then
      need_build=1
    fi
    if (( need_build == 1 )); then
      set +e
      if (( JSON_OUT == 1 )); then
        (cd "$WORKTREE_DIR" && npm run build) >&2
        build_rc=$?
      else
        echo "== merge-stream: building client/SSR bundle once in merge worktree"
        (cd "$WORKTREE_DIR" && npm run build)
        build_rc=$?
      fi
      set -e
      if (( build_rc == 0 )) && [[ -d "${WORKTREE_DIR}/build" && ! -L "${WORKTREE_DIR}/build" ]]; then
        printf '%s\n' "$merged_sha" >"${WORKTREE_DIR}/build/${BUILD_STAMP_NAME}" 2>/dev/null || true
      fi
    elif (( have_root_build == 1 )); then
      build_target="$(readlink -f "${REPO_ROOT}/build" 2>/dev/null || echo "${REPO_ROOT}/build")"
      ln -s "$build_target" "${WORKTREE_DIR}/build"
    elif (( JSON_OUT == 0 )); then
      echo "== merge-stream: skipping client/SSR build (gate scope fastTestMode=${fast_mode}; no UI/SSR inputs touched)"
    fi
  fi
  return "$build_rc"
}

# resolve_remote_gate_host [exclude]: returns "local" or a remote SSH host alias for the merged-tree gate
# (a leased `pick`; `exclude` skips one node/host, used for the sibling retry after an unreachable remote gate).
resolve_remote_gate_host() {
  local exclude="${1:-}"
  if [[ "$REMOTE_GATE_MODE" == "local" ]]; then
    echo "local"
    return 0
  fi
  if [[ "$REMOTE_GATE_MODE" != "auto" ]]; then
    echo "$REMOTE_GATE_MODE"
    return 0
  fi
  if [[ ! -f "$POOL_SCHEDULER" ]] || ! command -v node >/dev/null 2>&1; then
    echo "local"
    return 0
  fi
  local pick_json="" fields="" action="" host="" lease_id="" reason="" best="" elapsed=0 t0="$SECONDS"
  local max_wait="${KOVO_MERGE_GATE_PLACE_WAIT_SEC:-120}" poll="${KOVO_MERGE_GATE_PLACE_POLL_SEC:-15}"
  [[ "$max_wait" =~ ^[0-9]+$ ]] || max_wait=120
  [[ "$poll" =~ ^[1-9][0-9]*$ ]] || poll=15
  # Callers run this inside $(...): bind the merge-gate lease to THIS script's PID ($$ is the main shell
  # even in a subshell), never pool-scheduler's default process.ppid (the transient $(...) subshell,
  # which exits on echo and lets pool-leases prune the lease before the gate even starts).
  release_merge_gate_lease
  # Bounded placement wait: transient capacity waits re-pick every $poll s up to $max_wait s (a wait
  # records no lease); a non-transient wait (no_eligible_node, unparsable output) gates locally at once.
  while :; do
    set +e
    pick_json="$(node "$POOL_SCHEDULER" pick --job merge-gate --lease-pid "$$" --json \
      ${exclude:+--exclude-node "$exclude"} 2>/dev/null)"
    set -e
    # One parse -> action, leaseId, remote host, wait reason, best=<node>:<pct> (\x1f keeps empty fields).
    fields="$(PICK_JSON="$pick_json" node -e '
      let d = null
      try { d = JSON.parse(process.env.PICK_JSON || "") } catch (e) { d = { reason: "unparsable_pick_output" } }
      if (!d || typeof d !== "object") d = { reason: "unparsable_pick_output" }
      const s = (v, re) => (typeof v === "string" && re.test(v) ? v : "")
      const placed = d.action === "place"
      const pct = typeof d.bestHeadroom === "number" ? `${Math.round(d.bestHeadroom * 100)}%` : "-"
      process.stdout.write([placed ? "place" : "wait", s(d.leaseId, /^[\w.-]{1,80}$/),
        placed && d.local === false ? s(d.host, /^[^\s\x1f]{1,255}$/) : "", s(d.reason, /^[\w.:-]{1,64}$/) || "unknown",
        `${s(d.bestNode, /^[\w.-]{1,64}$/) || "-"}:${pct}`].join("\x1f"))
    ' 2>/dev/null || true)"
    IFS=$'\x1f' read -r action lease_id host reason best <<<"$fields" || true
    [[ -n "$lease_id" ]] && printf '%s\n' "$lease_id" >"$MERGE_GATE_LEASE_FILE" 2>/dev/null || true
    [[ "$action" == "place" ]] && break
    host=""
    elapsed=$(( SECONDS - t0 ))
    if [[ "$reason" =~ ^(pool_saturated|insufficient_cores|insufficient_ram)$ ]] && (( elapsed + poll <= max_wait )); then
      echo "merge-stream: gate placement wait reason=${reason:-unknown} best=${best:--:-}" \
        "(${elapsed}s/${max_wait}s); re-polling in ${poll}s" >&2
      sleep "$poll"
      continue
    fi
    echo "merge-stream: gate placement wait reason=${reason:-unknown} best=${best:--:-}" \
        "(${elapsed}s/${max_wait}s); gate runs locally" >&2
    break
  done
  echo "${host:-local}"
}

# run_remote_gate <host> <base_sha> <merged_sha> <label>: ship merged_sha via git bundle + scp and
# run worker-gate in an isolated remote worktree. Returns 0 on PASS, 75 when SSH/remote-repo is
# unreachable (caller falls back to local), or non-zero on actual gate failure (fail-closed).
run_remote_gate() {
  local host="$1" base_sha="$2" merged_sha="$3" label="${4:-}" rc=0
  if [[ ! -f "$POOL_SCHEDULER" ]] || ! command -v node >/dev/null 2>&1; then
    return 75
  fi
  local -a args=(
    "$POOL_SCHEDULER" remote-gate
    --host "$host"
    --repo "$REPO_ROOT"
    --sha "$merged_sha"
    --base-sha "$base_sha"
    --base-ref "$BASE_REF"
    --gate-cmd "$GATE_CMD"
  )
  if [[ -n "$label" && "$label" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$ ]]; then
    args+=(--branch "$label")
  fi
  if [[ -n "$REMOTE_REPO_DIR" ]]; then
    args+=(--remote-repo "$REMOTE_REPO_DIR")
  fi
  if [[ "$FORCE_FULL_GATE" == "1" ]]; then
    args+=(--full)
  fi
  start_merge_gate_heartbeat
  set +e
  if (( JSON_OUT == 1 )); then
    node "${args[@]}" >&2
    rc=$?
  else
    node "${args[@]}"
    rc=$?
  fi
  set -e
  stop_merge_gate_heartbeat
  return "$rc"
}

# run_remote_gate_or_sibling <host> <base_sha> <merged_sha> <label>: run_remote_gate; on exit 75 (unreachable)
# in auto mode, ONE sibling node from a fresh leased pick excluding <host> (the dead node's lease is released
# first) before the caller's local fallback. REMOTE_GATE_HOST = the host that ran last.
run_remote_gate_or_sibling() {
  local rc=0 sibling=""
  REMOTE_GATE_HOST="$1"
  run_remote_gate "$@" || rc=$?
  (( rc == 75 )) && [[ "$REMOTE_GATE_MODE" == "auto" ]] || return "$rc"
  sibling="$(resolve_remote_gate_host "$1")"
  [[ "$sibling" != "local" && "$sibling" != "$1" ]] || return "$rc"
  echo "merge-stream: notice — remote gate on '$1' unreachable; retrying on sibling '${sibling}'" >&2
  REMOTE_GATE_HOST="$sibling"
  rc=0
  run_remote_gate "$sibling" "${@:2}" || rc=$?
  return "$rc"
}

# run_gate <base_sha>: the single authoritative gate command on the merged tree in WORKTREE_DIR.
run_gate() {
  local base_sha="$1" rc=0
  set +e
  (
    cd "$WORKTREE_DIR"
    export KOVO_CONTRACT_BASE="$base_sha"
    export KOVO_GATE_BASE_REF="$base_sha"
    export KOVO_MERGE_STREAM_BASE="$BASE_REF"
    if [[ "$FORCE_FULL_GATE" == "1" ]]; then
      export KOVO_GATE_FULL=1
    fi
    if (( JSON_OUT == 1 )); then
      bash -c "$GATE_CMD" >&2
    else
      bash -c "$GATE_CMD"
    fi
  )
  rc=$?
  set -e
  return "$rc"
}

# run_kernel_review <dir> <base_sha>: independent kernel review lane (R3-05) over
# <base_sha>..HEAD of <dir>. Fast no-op on non-kernel ranges; fails closed on unreviewed kernel diffs.
# BH16-01: ALWAYS the trusted scripts/check-kernel-review.ts beside this script, never <dir>'s own copy — a
# candidate branch must not be able to weaken the checker to self-approve (matches merge-batch.mjs).
run_kernel_review() {
  local dir="$1" base_sha="$2" rc=0 checker="${SCRIPT_DIR}/check-kernel-review.ts"
  if [[ ! -f "$checker" ]]; then
    echo "merge-stream: trusted kernel review checker missing (${checker}); failing closed" >&2
    return 1
  fi
  set +e
  if (( JSON_OUT == 1 )); then
    node "$checker" --root "$dir" --base "$base_sha" >&2
  else
    node "$checker" --root "$dir" --base "$base_sha"
  fi
  rc=$?
  set -e
  return "$rc"
}

# stamp_merge_gate_note <base_sha> <merged_sha>: `merge-gate: PASS <digest> <tree-sha>` on the
# merged SHA BEFORE fast-forwarding so .githooks/reference-transaction accepts the update.
stamp_merge_gate_note() {
  local base_sha="$1" merged_sha="$2" tree_sha digest
  tree_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${merged_sha}^{tree}")"
  digest="$(
    if command -v sha256sum >/dev/null 2>&1; then
      printf '%s|%s|%s|%s' "$base_sha" "$merged_sha" "$tree_sha" "$GATE_CMD" | sha256sum | awk '{print $1}'
    else
      node -e 'const c=require("node:crypto");console.log(c.createHash("sha256").update(process.argv[1]).digest("hex"))' "${base_sha}|${merged_sha}|${tree_sha}|${GATE_CMD}"
    fi
  )"
  local -a id_args=()
  if [[ -z "${GIT_COMMITTER_NAME:-}" || -z "${GIT_AUTHOR_NAME:-}" ]] && [[ -z "$(git -C "$REPO_ROOT" config --get user.name 2>/dev/null || true)" ]]; then
    id_args+=(-c user.name="kovo-merge-stream")
  fi
  if [[ -z "${GIT_COMMITTER_EMAIL:-}" || -z "${GIT_AUTHOR_EMAIL:-}" ]] && [[ -z "$(git -C "$REPO_ROOT" config --get user.email 2>/dev/null || true)" ]]; then
    id_args+=(-c user.email="merge-stream@kovo.local")
  fi
  git -C "$REPO_ROOT" ${id_args[@]+"${id_args[@]}"} notes --ref=refs/notes/merge-gate add -f -m "merge-gate: PASS ${digest} ${tree_sha}" "$merged_sha" >/dev/null 2>&1
}

# fast_forward_base <old_sha> <new_sha> <label>: CAS fast-forward of refs/heads/BASE_REF.
# On failure sets FF_STATUS / FF_REASON and returns 1.
FF_STATUS=""
FF_REASON=""
REF_LOCK_FILE="${REPO_COMMON_DIR:+${REPO_COMMON_DIR}/kovo-ref-update.lock}"

# The CAS compare + ref update runs under a short repo-wide flock (shared with merge-batch.mjs) so two
# concurrent landings can never both pass the BASE_MOVED check. The lock is NEVER held across a gate.
fast_forward_base() {
  local old_sha="$1" new_sha="$2" label="$3" lock_fd="" rc=0
  FF_STATUS=""; FF_REASON=""
  [[ "$new_sha" == "$old_sha" ]] && return 0
  if [[ -n "$REF_LOCK_FILE" ]] && command -v flock >/dev/null 2>&1; then
    { exec {lock_fd}>>"$REF_LOCK_FILE"; } 2>/dev/null || lock_fd=""
    if [[ -n "$lock_fd" ]] && ! flock -w "${KOVO_REF_LOCK_WAIT_SEC:-10}" "$lock_fd"; then
      exec {lock_fd}>&-
      FF_STATUS="FF_FAILED"; FF_REASON="timed out waiting for ref-update lock ${REF_LOCK_FILE}; '${BASE_REF}' untouched"
      return 1
    fi
  fi
  fast_forward_base_locked "$old_sha" "$new_sha" "$label" || rc=$?
  if [[ -n "$lock_fd" ]]; then
    flock -u "$lock_fd" 2>/dev/null || true
    exec {lock_fd}>&-
  fi
  return "$rc"
}

fast_forward_base_locked() {
  local old_sha="$1" new_sha="$2" label="$3" current base_wt="" wt_path="" line
  current="$(git -C "$REPO_ROOT" rev-parse --verify "refs/heads/${BASE_REF}^{commit}" 2>/dev/null || true)"
  if [[ -z "$current" ]]; then
    FF_STATUS="FAIL"; FF_REASON="base ref 'refs/heads/${BASE_REF}' is not a local branch; cannot fast-forward"
    return 1
  fi
  if [[ "$current" != "$old_sha" ]]; then
    FF_STATUS="BASE_MOVED"; FF_REASON="'${BASE_REF}' moved from ${old_sha:0:8} to ${current:0:8} while gate ran; re-run merge-stream.sh"
    return 1
  fi
  # Stamp refs/notes/merge-gate on the merged SHA BEFORE the ref update (the reference-transaction
  # hook verifies it) and only AFTER the CAS check, under the same ref-update lock, so a concurrent
  # lander can never interleave its note write with ours.
  if ! stamp_merge_gate_note "$old_sha" "$new_sha"; then
    FF_STATUS="FAIL"; FF_REASON="could not stamp refs/notes/merge-gate on ${new_sha:0:8}; '${BASE_REF}' untouched"
    return 1
  fi

  # Find if refs/heads/$BASE_REF is checked out in any worktree.
  while IFS= read -r line; do
    case "$line" in
      worktree\ *) wt_path="${line#worktree }" ;;
      branch\ *)
        if [[ "${line#branch }" == "refs/heads/${BASE_REF}" ]]; then
          base_wt="$wt_path"
          break
        fi
        ;;
      "") wt_path="" ;;
    esac
  done < <(git -C "$REPO_ROOT" worktree list --porcelain)

  if [[ -n "$base_wt" ]]; then
    local ff_ok=1
    if (( JSON_OUT == 1 )); then
      git -C "$base_wt" merge --ff-only "$new_sha" >/dev/null 2>&1 || ff_ok=0
    else
      git -C "$base_wt" merge --ff-only "$new_sha" || ff_ok=0
    fi
    if (( ff_ok == 0 )); then
      FF_STATUS="FF_FAILED"; FF_REASON="git merge --ff-only failed in worktree '${base_wt}'"
      return 1
    fi
  else
    if ! git -C "$REPO_ROOT" update-ref -m "merge-stream: Fast-forward ${label}" "refs/heads/${BASE_REF}" "$new_sha" "$old_sha"; then
      FF_STATUS="FF_FAILED"; FF_REASON="git update-ref refs/heads/${BASE_REF} ${old_sha:0:8} -> ${new_sha:0:8} refused (main-ref guard or concurrent update)"
      return 1
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------------------------------
# Merge lock (speculative pre-gate): taken only AFTER the lock-free gate PASSED
# ---------------------------------------------------------------------------------------------

MERGE_LOCK_NAME="kovo-dispatch-merge.lock"
MERGE_LOCK_WAIT_S=0
MERGE_LOCK_ORPHAN_S=60

# resolve_merge_lock_path: --merge-lock / KOVO_MERGE_LOCK_DIR (dir | off), default
# <git-common-dir>/kovo-dispatch-merge.lock (the lock scripts/kovo-dispatch.mjs serializes merges on).
resolve_merge_lock_path() {
  [[ -z "$MERGE_LOCK_STATE" ]] || return 0
  case "$MERGE_LOCK_DIR" in
    off|none|0|false) MERGE_LOCK_PATH="" ;;
    "") MERGE_LOCK_PATH="${REPO_COMMON_DIR:+${REPO_COMMON_DIR}/${MERGE_LOCK_NAME}}" ;;
    *) MERGE_LOCK_PATH="$MERGE_LOCK_DIR" ;;
  esac
}

# pid_is_ancestor <pid>: is <pid> this process or one of its ancestors? (/proc walk; `ps` fallback)
pid_is_ancestor() {
  local target="$1" cur="$$" next="" stat="" i
  [[ "$target" =~ ^[0-9]+$ ]] || return 1
  for (( i = 0; i < 64; i++ )); do
    [[ "$cur" == "$target" ]] && return 0
    (( cur > 1 )) || return 1
    if [[ -r "/proc/${cur}/stat" ]]; then
      stat="$(cat "/proc/${cur}/stat" 2>/dev/null || true)"
      stat="${stat##*) }"
      read -r _ next _ <<<"$stat" || next=""
    else
      next="$(ps -o ppid= -p "$cur" 2>/dev/null | tr -d ' ' || true)"
    fi
    [[ "$next" =~ ^[0-9]+$ ]] || return 1
    cur="$next"
  done
  return 1
}

pid_alive() {
  [[ "$1" =~ ^[0-9]+$ ]] || return 1
  [[ -d "/proc/$1" ]] || kill -0 "$1" 2>/dev/null || ps -p "$1" >/dev/null 2>&1
}

# acquire_merge_lock: mkdir lock compatible with kovo-dispatch.mjs `withMergeLock` (owner.json
# {pid,host,at}; same-host dead-owner and unreadable-owner orphans older than 60s are reclaimed).
# A lock owned by this process or an ancestor (caller already serializes us) is INHERITED, never
# re-acquired or released. Returns 1 when still held after KOVO_MERGE_LOCK_WAIT_SEC (default 3600).
acquire_merge_lock() {
  [[ -n "$MERGE_LOCK_PATH" && -z "$MERGE_LOCK_STATE" ]] || return 0
  if [[ "${KOVO_MERGE_LOCK_HELD:-0}" == "1" ]]; then
    MERGE_LOCK_STATE="inherited"
    return 0
  fi
  local timeout="${KOVO_MERGE_LOCK_WAIT_SEC:-3600}" start me owner pid host stale mtime announced=0
  [[ "$timeout" =~ ^[0-9]+$ ]] || timeout=3600
  me="$(uname -n 2>/dev/null || echo unknown)"
  start="$(date +%s)"
  while :; do
    if mkdir -- "$MERGE_LOCK_PATH" 2>/dev/null; then
      MERGE_LOCK_STATE="owned"
      printf '{"pid":%s,"host":"%s","at":"%s"}' "$$" "$(json_escape "$me")" "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" \
        >"${MERGE_LOCK_PATH}/owner.json" 2>/dev/null || true
      break
    fi
    if [[ ! -d "$MERGE_LOCK_PATH" ]]; then
      # mkdir failed for a reason other than EEXIST (missing parent / permissions): fail closed.
      [[ -d "$(dirname -- "$MERGE_LOCK_PATH")" ]] || { MERGE_LOCK_WAIT_S=$(( $(date +%s) - start )); return 1; }
      # A non-directory squatting on the lock path (stray file) must still honor the timeout.
      if (( $(date +%s) - start >= timeout )); then
        MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
        return 1
      fi
      sleep 0.2
      continue
    fi
    owner="$(cat "${MERGE_LOCK_PATH}/owner.json" 2>/dev/null || true)"
    pid="$(printf '%s' "$owner" | grep -oE '"pid":[0-9]+' | head -1 | cut -d: -f2 || true)"
    host="$(printf '%s' "$owner" | grep -oE '"host":"[^"]*"' | head -1 | sed -e 's/^"host":"//' -e 's/"$//' || true)"
    stale=0
    if [[ -n "$pid" && "$host" == "$me" ]]; then
      if pid_is_ancestor "$pid"; then
        MERGE_LOCK_STATE="inherited"
        break
      fi
      pid_alive "$pid" || stale=1
    elif [[ -z "$pid" ]]; then
      mtime="$(stat -c %Y -- "$MERGE_LOCK_PATH" 2>/dev/null || echo "")"
      [[ "$mtime" =~ ^[0-9]+$ ]] && (( $(date +%s) - mtime > MERGE_LOCK_ORPHAN_S )) && stale=1
    fi
    if (( stale == 1 )); then
      say "== merge-stream: reclaiming orphaned merge lock ${MERGE_LOCK_PATH} (owner pid ${pid:-unknown} gone)"
      rm -rf -- "$MERGE_LOCK_PATH" >/dev/null 2>&1 || true
      continue
    fi
    # Announce BEFORE the timeout check: `date +%s` is whole-second, so a short wait can expire on
    # the first live-holder observation and must still report that it waited on the lock.
    if (( announced == 0 )); then
      say "== merge-stream: speculative gate PASSED; waiting for merge lock ${MERGE_LOCK_PATH} (held by pid ${pid:-unknown})"
      announced=1
    fi
    if (( $(date +%s) - start >= timeout )); then
      MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
      return 1
    fi
    sleep 0.2
  done
  MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
  return 0
}

# Atomically update host incremental `tsc` seed cache AFTER PASS + fast-forward.
# Only a real buildinfo (TS `version` + NON-EMPTY `fileNames`) is ever promoted: a degenerate stub
# (e.g. a warm-slot test fixture) in the shared host seed made every later worktree typecheck cold.
refresh_tsc_seed() {
  local tsc_cache_dir tsc_cache_file tsc_cache_tmp
  [[ -s "${WORKTREE_DIR}/.kovo/tsc.tsbuildinfo" ]] || return 0
  node -e '
    const d = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"))
    if (!d || typeof d !== "object" || !Array.isArray(d.fileNames) || d.fileNames.length === 0
        || typeof d.version !== "string" || d.version.length === 0) process.exit(1)
  ' "${WORKTREE_DIR}/.kovo/tsc.tsbuildinfo" 2>/dev/null || return 0
  if [[ "$BASE_REF" == "main" || -n "${KOVO_TSC_CACHE_FILE:-}" ]]; then
    tsc_cache_dir="${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}"
    tsc_cache_file="${KOVO_TSC_CACHE_FILE:-${tsc_cache_dir}/main.tsbuildinfo}"
    if mkdir -p "$(dirname "$tsc_cache_file")" 2>/dev/null; then
      tsc_cache_tmp="${tsc_cache_file}.tmp.$$"
      if cp "${WORKTREE_DIR}/.kovo/tsc.tsbuildinfo" "$tsc_cache_tmp" 2>/dev/null \
         && mv -f "$tsc_cache_tmp" "$tsc_cache_file" 2>/dev/null; then
        :
      else
        rm -f "$tsc_cache_tmp" 2>/dev/null || true
      fi
    fi
  fi
  return 0
}

# sync_priorities: refresh the machine-generated live-status.md right after BASE_REF moved
# (scripts/sync-priorities.mjs, ~50ms, $0 LLM). Best-effort: never fails or slows the merge.
# Curated plans in priorities.md are never touched. An overridden KOVO_GATE_STATE_DIR
# (tests/sandboxes) keeps the output beside that state dir instead of ~/.config/kovo/live-status.md.
sync_priorities() {
  local script="${REPO_ROOT}/scripts/sync-priorities.mjs"
  local -a out_args=()
  [[ -f "$script" ]] && command -v node >/dev/null 2>&1 || return 0
  if [[ -n "${KOVO_GATE_STATE_DIR:-}" && -z "${KOVO_STATE_DIR:-}" ]]; then
    out_args=(--out "${STATE_DIR}/live-status.md")
  fi
  node "$script" --quiet --repo "$REPO_ROOT" "${out_args[@]}" </dev/null >/dev/null || true
  return 0
}

# sync_remote_main <sha>: fire-and-forget incremental sync of the new `main` to the remote pool nodes
# (scripts/sync-remote-main.mjs --async detaches immediately). Skipped for non-main bases, under
# KOVO_NO_REMOTE_SYNC=1 (tests), and in repos without the script (isolated temp repos).
sync_remote_main() {
  local sha="$1" script="${REPO_ROOT}/scripts/sync-remote-main.mjs"
  [[ "$BASE_REF" == "main" && "${KOVO_NO_REMOTE_SYNC:-0}" != "1" && -f "$script" ]] || return 0
  command -v node >/dev/null 2>&1 || return 0
  node "$script" --async --branch "$BASE_REF" --sha "$sha" </dev/null >/dev/null 2>&1 || true
  return 0
}

# post_landing_hooks: opt-in (--push / --sync-warm-farm) actions that run ONLY after BASE_REF was
# fast-forwarded on a PASS gate. Both are non-fatal: the local landing already happened, so a rejected
# push or an offline warm-farm host only warns (on the real stderr in quiet mode) and never flips the
# result. HOOK_NOTES collects `push=ok|failed sync=ok|offline|failed` for the final status line.
hook_warn() {
  local msg="merge-stream: warning: $*"
  printf '%s\n' "$msg" >&2
  if [[ "$ERR_FD" != "2" ]]; then printf '%s\n' "$msg" >&"$ERR_FD" || true; fi  # quiet mode: also the real stderr
}
post_landing_hooks() {
  local rc=0 sync_bin
  (( AUTO_PUSH == 1 || AUTO_SYNC_FARM == 1 )) || return 0
  release_merge_lock  # BASE_REF already landed: never hold peers' merge lock across a push / ssh round-trip
  if (( AUTO_PUSH == 1 )); then
    if git -C "$REPO_ROOT" push origin "$BASE_REF" >&2; then
      HOOK_NOTES+=" push=ok"
    else
      rc=$?
      HOOK_NOTES+=" push=failed"
      hook_warn "--push: git push origin ${BASE_REF} failed (rc=${rc}); '${BASE_REF}' landed locally — push manually"
    fi
  fi
  if (( AUTO_SYNC_FARM == 1 )); then
    sync_bin="${KOVO_SYNC_WARM_FARM_BIN:-${SCRIPT_DIR}/sync-warm-farm.sh}"
    rc=0
    (cd "$REPO_ROOT" && bash "$sync_bin" --ref "$BASE_REF" </dev/null >&2) || rc=$?
    case "$rc" in
      0) HOOK_NOTES+=" sync=ok" ;;
      75) HOOK_NOTES+=" sync=offline"; hook_warn "--sync-warm-farm: warm-farm host unreachable; skipped (local merge unaffected)" ;;
      *) HOOK_NOTES+=" sync=failed"; hook_warn "--sync-warm-farm: sync-warm-farm.sh exited ${rc}; local merge unaffected" ;;
    esac
  fi
  return 0
}

# retry_on_base_moved: single-branch only. When BASE_REF moved while the gate ran and a retry is left,
# release every resource (slot flock, temp dirs, quiet-log redirection) and re-exec this script with the
# original arguments so the stream is re-merged onto the NEW base and re-gated. Returns only when no
# retry applies.
retry_on_base_moved() {
  [[ "$FF_STATUS" == "BASE_MOVED" ]] && (( BASE_MOVED_RETRIES > 0 )) || return 0
  local note
  note="merge-stream: notice — ${FF_REASON}; BASE_MOVED retry $(( MAX_BASE_MOVED_RETRIES - BASE_MOVED_RETRIES + 1 ))/${MAX_BASE_MOVED_RETRIES}: re-merging '${STREAM_REF}' onto the new '${BASE_REF}' and re-gating"
  log_status_line "$note"
  cleanup
  release_merge_gate_lease
  trap - EXIT
  if [[ -n "$SLOT_FD" ]]; then exec {SLOT_FD}>&-; fi
  [[ -n "$RUN_TMPDIR" ]] && unset TMPDIR
  if [[ "$OUT_FD" != "1" ]]; then exec 1>&"$OUT_FD" {OUT_FD}>&-; fi
  if [[ "$ERR_FD" != "2" ]]; then exec 2>&"$ERR_FD" {ERR_FD}>&-; fi
  printf '%s\n' "$note" >&2
  # An OWNED merge lock is carried across the exec (same PID keeps owning it), so the re-merge +
  # re-gate onto the moved base runs under the lock and lock-respecting peers cannot move it again.
  local carry=""
  [[ "$MERGE_LOCK_STATE" == "owned" ]] && carry="$MERGE_LOCK_PATH"
  exec env KOVO_MERGE_BASE_MOVED_RETRIES="$(( BASE_MOVED_RETRIES - 1 ))" _KOVO_MERGE_STREAM_T0="$t0" \
    _KOVO_MERGE_LOCK_OWNED="$carry" bash "$SCRIPT_PATH" "${ORIG_ARGS[@]}"
}

merge_args_base() {
  MERGE_ARGS=(merge --no-edit)
  if (( NO_FF == 1 )); then
    MERGE_ARGS+=(--no-ff)
  fi
}

# =============================================================================================
# --train mode
# =============================================================================================
if (( TRAIN == 1 )); then
  STREAM_REF="$(join_csv "${TRAIN_REFS[@]}")"
  TRAIN_MERGED=()
  TRAIN_FAILED=()
  TRAIN_CONFLICT=()
  TRAIN_SKIP_KERNEL=()
  TRAIN_SKIP_MISSING=()
  TRAIN_NOOP=()
  TRAIN_LANDINGS=()
  TRAIN_GATE_RUNS=0
  TRAIN_ABORT_STATUS=""
  TRAIN_ABORT_REASON=""
  CUR_BASE="$BASE_SHA"

  # --- Classification (parallel) -----------------------------------------------------------
  # Each candidate is resolved, checked for "already in base", and run through the authoritative
  # kernel review lane (`check-kernel-review.ts --base <merge-base>`) in its own throw-away
  # worktree at the branch tip. A kernel failure EXCLUDES the branch; it never bypasses the lane.
  CLASSIFY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-train-classify-XXXXXX")"
  EPHEMERAL_WORKTREES+=("$CLASSIFY_DIR")
  declare -A REF_SHA=()
  CLASSIFY_PIDS=()
  CLASSIFY_IDX=()
  idx=0
  for ref in "${TRAIN_REFS[@]}"; do
    idx=$(( idx + 1 ))
    sha="$(git -C "$REPO_ROOT" rev-parse --verify "${ref}^{commit}" 2>/dev/null || true)"
    if [[ -z "$sha" ]]; then
      TRAIN_SKIP_MISSING+=("$ref")
      echo "TRAIN_SKIP_MISSING ${ref}" >&2
      continue
    fi
    REF_SHA[$ref]="$sha"
    if git -C "$REPO_ROOT" merge-base --is-ancestor "$sha" "$BASE_SHA" 2>/dev/null; then
      TRAIN_NOOP+=("$ref")
      echo "TRAIN_SKIP_NOOP ${ref} (already in ${BASE_REF})" >&2
      continue
    fi
    if [[ "$SKIP_KERNEL_REVIEW" == "1" ]]; then
      echo "ok" >"$CLASSIFY_DIR/$idx.verdict"
      CLASSIFY_IDX+=("$idx:$ref")
      continue
    fi
    (
      set +e
      wt="$CLASSIFY_DIR/wt-$idx"
      mb="$(git -C "$REPO_ROOT" merge-base "$BASE_SHA" "$sha" 2>/dev/null)"
      if [[ -z "$mb" ]]; then echo "kernel:no-merge-base" >"$CLASSIFY_DIR/$idx.verdict"; exit 0; fi
      if ! git -C "$REPO_ROOT" worktree add --quiet --detach "$wt" "$sha" >/dev/null 2>&1; then
        echo "kernel:worktree-failed" >"$CLASSIFY_DIR/$idx.verdict"; exit 0
      fi
      link_node_modules "$wt"
      JSON_OUT=1 run_kernel_review "$wt" "$mb" >"$CLASSIFY_DIR/$idx.log" 2>&1
      rc=$?
      if (( rc == 0 )); then echo "ok" >"$CLASSIFY_DIR/$idx.verdict"; else echo "kernel:rc=$rc" >"$CLASSIFY_DIR/$idx.verdict"; fi
      git -C "$REPO_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || rm -rf "$wt"
    ) &
    CLASSIFY_PIDS+=("$!")
    CLASSIFY_IDX+=("$idx:$ref")
  done
  for pid in "${CLASSIFY_PIDS[@]}"; do
    wait "$pid" || true
  done
  git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true

  CANDIDATES=()
  for entry in "${CLASSIFY_IDX[@]}"; do
    i="${entry%%:*}"
    ref="${entry#*:}"
    verdict="$(cat "$CLASSIFY_DIR/$i.verdict" 2>/dev/null || echo 'kernel:no-verdict')"
    if [[ "$verdict" == "ok" ]]; then
      CANDIDATES+=("$ref")
    else
      TRAIN_SKIP_KERNEL+=("$ref")
      echo "TRAIN_SKIP_KERNEL ${ref} (${verdict}; independent kernel review lane required — merge it alone once reviewed)" >&2
      [[ -f "$CLASSIFY_DIR/$i.log" ]] && tail -5 "$CLASSIFY_DIR/$i.log" >&2
    fi
  done

  TRAIN_N=${#CANDIDATES[@]}
  MAX_DEPTH=1
  _p=1
  while (( _p < TRAIN_N )); do _p=$(( _p * 2 )); MAX_DEPTH=$(( MAX_DEPTH + 1 )); done
  # MAX_DEPTH = ceil(log2 N) + 1

  if (( TRAIN_N > 0 )); then
    acquire_worktree "$CUR_BASE"
  fi

  # build_train_tip <ref>...: reset worktree to CUR_BASE and merge refs in order. Conflicting refs
  # are ejected (TRAIN_CONFLICT) without aborting the rest. Sets BUILT_REFS and BUILT_TIP.
  BUILT_REFS=()
  BUILT_TIP=""
  build_train_tip() {
    local ref
    BUILT_REFS=()
    BUILT_TIP="$CUR_BASE"
    if ! reset_worktree "$WORKTREE_DIR" "$CUR_BASE"; then
      TRAIN_ABORT_STATUS="FAIL"
      TRAIN_ABORT_REASON="could not reset merge worktree ${WORKTREE_DIR} to ${CUR_BASE:0:8}"
      return 1
    fi
    merge_args_base
    for ref in "$@"; do
      if git -C "$WORKTREE_DIR" merge-base --is-ancestor "${REF_SHA[$ref]}" HEAD 2>/dev/null; then
        BUILT_REFS+=("$ref")
        continue
      fi
      if git -C "$WORKTREE_DIR" "${MERGE_ARGS[@]}" "${REF_SHA[$ref]}" -m "Merge ${ref} (merge train)" >/dev/null 2>&1; then
        BUILT_REFS+=("$ref")
      else
        git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || git -C "$WORKTREE_DIR" reset --hard -q HEAD >/dev/null 2>&1 || true
        TRAIN_CONFLICT+=("$ref")
        echo "TRAIN_EJECT_CONFLICT ${ref}" >&2
      fi
    done
    BUILT_TIP="$(git -C "$WORKTREE_DIR" rev-parse HEAD)"
    return 0
  }

  # verify_tip: worker-gate on the merged tree + kernel review lane over CUR_BASE..tip (exactly the
  # single-branch invariants). Returns 0 on PASS.
  verify_tip() {
    local label="$1" build_rc=0 gate_target="" rg_rc=0 ran_remote=0
    TRAIN_GATE_RUNS=$(( TRAIN_GATE_RUNS + 1 ))
    gate_target="$(resolve_remote_gate_host)"
    if [[ "$gate_target" != "local" ]]; then
      echo "== merge-train: gate #${TRAIN_GATE_RUNS} on remote host ${gate_target} (${BASE_REF}@${CUR_BASE:0:8} + [${label}] -> ${BUILT_TIP:0:8})" >&2
      JSON_OUT=1 run_remote_gate_or_sibling "$gate_target" "$CUR_BASE" "$BUILT_TIP" "$label" || rg_rc=$?
      gate_target="$REMOTE_GATE_HOST"
      if (( rg_rc == 0 )); then
        ran_remote=1
      elif (( rg_rc == 75 )); then
        echo "merge-stream: notice — remote gate on '${gate_target}' unreachable; falling back to local gate" >&2
      else
        echo "TRAIN_GATE FAIL [${label}] (remote gate on '${gate_target}' exited ${rg_rc})" >&2
        return 1
      fi
    fi
    if (( ran_remote == 0 )); then
      echo "== merge-train: gate #${TRAIN_GATE_RUNS} on ${BASE_REF}@${CUR_BASE:0:8} + [${label}] -> ${BUILT_TIP:0:8}" >&2
      set +e
      prepare_build "$CUR_BASE" "$BUILT_TIP"
      build_rc=$?
      set -e
      if (( build_rc != 0 )); then
        echo "TRAIN_GATE FAIL [${label}] (pre-gate npm run build exited ${build_rc})" >&2
        return 1
      fi
      if ! JSON_OUT=1 run_gate "$CUR_BASE"; then
        echo "TRAIN_GATE FAIL [${label}]" >&2
        return 1
      fi
    fi
    release_merge_gate_lease
    if [[ "$SKIP_KERNEL_REVIEW" != "1" ]] && ! JSON_OUT=1 run_kernel_review "$WORKTREE_DIR" "$CUR_BASE"; then
      echo "TRAIN_GATE FAIL [${label}] (kernel review lane on merged range)" >&2
      return 1
    fi
    echo "TRAIN_GATE PASS [${label}]" >&2
    return 0
  }

  # land_tip <refs...>: stamp + fast-forward (skipped under --dry-run), advance CUR_BASE.
  land_tip() {
    local label
    label="$(join_csv "$@")"
    if (( DRY_RUN == 0 )); then
      # Serialize the landing with kovo-dispatch / merge-batch / single-branch merge-stream on the
      # repo-wide merge lock (held only for red re-check + stamp + fast-forward, never across a gate).
      resolve_merge_lock_path
      if ! acquire_merge_lock; then
        TRAIN_ABORT_STATUS="LOCK_TIMEOUT"
        TRAIN_ABORT_REASON="merge lock ${MERGE_LOCK_PATH} not acquired after ${MERGE_LOCK_WAIT_S}s; '${BASE_REF}' left at ${CUR_BASE:0:8}"
        return 1
      fi
      if red_lock_present; then
        release_merge_lock
        TRAIN_ABORT_STATUS="BLOCKED_RED_MAIN"
        TRAIN_ABORT_REASON="main became locked red while the train gated (${LOCK_FILE}: $(red_lock_summary)); '${BASE_REF}' left at ${CUR_BASE:0:8}"
        return 1
      fi
      # JSON_OUT=1 keeps `git merge --ff-only` chatter off stdout (train stdout = summary only).
      # fast_forward_base stamps refs/notes/merge-gate under the ref-update lock before the CAS update.
      if ! JSON_OUT=1 fast_forward_base "$CUR_BASE" "$BUILT_TIP" "train [${label}]"; then
        release_merge_lock
        TRAIN_ABORT_STATUS="$FF_STATUS"
        TRAIN_ABORT_REASON="$FF_REASON"
        return 1
      fi
      release_merge_lock
      refresh_tsc_seed
    fi
    echo "TRAIN_LANDED ${BUILT_TIP} [${label}]" >&2
    TRAIN_LANDINGS+=("$BUILT_TIP")
    TRAIN_MERGED+=("$@")
    CUR_BASE="$BUILT_TIP"
    return 0
  }

  # train_process <depth> <refs...>: land the maximal green subset of refs. Every subset is gated
  # before it is landed or ejected; no branch is ever ejected on an inferred (untested) failure.
  train_process() {
    local depth="$1"; shift
    local refs=("$@") built mid first second r
    (( ${#refs[@]} == 0 )) && return 0
    [[ -n "$TRAIN_ABORT_STATUS" ]] && return 0

    build_train_tip "${refs[@]}" || return 0
    built=("${BUILT_REFS[@]}")
    (( ${#built[@]} == 0 )) && return 0
    if [[ "$BUILT_TIP" == "$CUR_BASE" ]]; then
      TRAIN_NOOP+=("${built[@]}")
      return 0
    fi
    if verify_tip "$(join_csv "${built[@]}")"; then
      land_tip "${built[@]}" || return 0
      return 0
    fi
    if (( ${#built[@]} == 1 )); then
      TRAIN_FAILED+=("${built[0]}")
      echo "TRAIN_EJECT_FAILED ${built[0]}" >&2
      return 0
    fi

    if (( depth >= MAX_DEPTH )); then
      for r in "${built[@]}"; do
        TRAIN_FAILED+=("$r")
        echo "TRAIN_EJECT_FAILED ${r} (bisection depth ${MAX_DEPTH} exhausted)" >&2
      done
      return 0
    fi

    mid=$(( (${#built[@]} + 1) / 2 ))
    first=("${built[@]:0:mid}")
    second=("${built[@]:mid}")
    echo "== merge-train: bisecting (depth $(( depth + 1 ))/${MAX_DEPTH}) [$(join_csv "${first[@]}")] | [$(join_csv "${second[@]}")]" >&2
    train_process $(( depth + 1 )) "${first[@]}"
    [[ -n "$TRAIN_ABORT_STATUS" ]] && return 0
    # Always gate the second half, even when every ref of the first half landed (CUR_BASE + second
    # half then reproduces the failing tree): the failing run may have been a transient flake, and
    # inferring "second half must be bad" would eject an innocent branch without ever testing it.
    train_process $(( depth + 1 )) "${second[@]}"
  }

  if (( TRAIN_N > 0 )); then
    echo "== merge-train: ${TRAIN_N} candidate(s) onto ${BASE_REF}@${BASE_SHA:0:8} in ${WORKTREE_DIR} (max bisection depth ${MAX_DEPTH})" >&2
    train_process 0 "${CANDIDATES[@]}"
  fi

  LOCK_CLEARED="false"
  if [[ -z "$TRAIN_ABORT_STATUS" && "${KOVO_DEFER_RED_LOCK_CLEAR:-0}" != "1" ]] && (( CLEAR_RED_LOCK == 1 && DRY_RUN == 0 && ${#TRAIN_LANDINGS[@]} > 0 )) && red_lock_waived; then
    rm -f "$LOCK_FILE"
    LOCK_CLEARED="true"
  fi
  if (( DRY_RUN == 0 && ${#TRAIN_LANDINGS[@]} > 0 )); then
    sync_priorities
    sync_remote_main "$CUR_BASE"
    post_landing_hooks
  fi

  not_landed=$(( ${#TRAIN_FAILED[@]} + ${#TRAIN_CONFLICT[@]} + ${#TRAIN_SKIP_KERNEL[@]} + ${#TRAIN_SKIP_MISSING[@]} ))
  if [[ -n "$TRAIN_ABORT_STATUS" ]]; then
    train_status="TRAIN_ABORTED"
    train_ok=false
    train_rc=1
  elif (( not_landed == 0 )); then
    train_status="$([[ $DRY_RUN -eq 1 ]] && echo TRAIN_PASS_DRY_RUN || echo TRAIN_PASS)"
    train_ok=true
    train_rc=0
  elif (( ${#TRAIN_MERGED[@]} > 0 )); then
    train_status="TRAIN_PARTIAL"
    train_ok=false
    train_rc=1
  else
    train_status="TRAIN_FAILED"
    train_ok=false
    train_rc=1
  fi
  elapsed=$(( $(date +%s) - t0 ))
  summary="TRAIN_MERGED=$(join_csv "${TRAIN_MERGED[@]}") TRAIN_FAILED=$(join_csv "${TRAIN_FAILED[@]}") TRAIN_CONFLICT=$(join_csv "${TRAIN_CONFLICT[@]}") TRAIN_SKIP_KERNEL=$(join_csv "${TRAIN_SKIP_KERNEL[@]}")"
  if (( ${#TRAIN_SKIP_MISSING[@]} > 0 )); then
    summary+=" TRAIN_SKIP_MISSING=$(join_csv "${TRAIN_SKIP_MISSING[@]}")"
  fi
  if (( JSON_OUT == 1 )); then
    echo "$summary" >&"$ERR_FD"
    printf '{"ok":%s,"status":"%s","base":"%s","train":%s,"merged":%s,"failed":%s,"conflict":%s,"skippedKernel":%s,"skippedMissing":%s,"noop":%s,"landings":%s,"gateRuns":%s,"oldSha":"%s","newSha":"%s","dryRun":%s,"redLockFile":"%s","redLockCleared":%s,"elapsedSeconds":%s,"reason":"%s"}\n' \
      "$train_ok" "$train_status" "$(json_escape "$BASE_REF")" \
      "$(json_str_array "${TRAIN_REFS[@]}")" \
      "$(json_str_array "${TRAIN_MERGED[@]}")" \
      "$(json_str_array "${TRAIN_FAILED[@]}")" \
      "$(json_str_array "${TRAIN_CONFLICT[@]}")" \
      "$(json_str_array "${TRAIN_SKIP_KERNEL[@]}")" \
      "$(json_str_array "${TRAIN_SKIP_MISSING[@]}")" \
      "$(json_str_array "${TRAIN_NOOP[@]}")" \
      "$(json_str_array "${TRAIN_LANDINGS[@]}")" \
      "$TRAIN_GATE_RUNS" "$BASE_SHA" "$CUR_BASE" \
      "$([[ $DRY_RUN -eq 1 ]] && echo true || echo false)" \
      "$(json_escape "$LOCK_FILE")" "$LOCK_CLEARED" "$elapsed" \
      "$(json_escape "${TRAIN_ABORT_REASON:-$summary}")" >&"$OUT_FD"
  fi
  train_line="$(printf 'merge-stream: %s (base=%s %s..%s, gate-runs=%s, elapsed=%ss%s%s%s%s)' \
    "$train_status" "$BASE_REF" "${BASE_SHA:0:8}" "${CUR_BASE:0:8}" "$TRAIN_GATE_RUNS" "$elapsed" \
    "$([[ "$LOCK_CLEARED" == "true" ]] && echo ', red-lock=cleared' || echo '')" "${HOOK_NOTES// /, }" \
    "${TRAIN_ABORT_REASON:+, reason=${TRAIN_ABORT_REASON}}" "$(log_suffix)")"
  if (( JSON_OUT == 0 )); then printf '%s\n%s\n' "$summary" "$train_line" >&"$OUT_FD"; fi
  if (( train_rc != 0 )) && [[ -n "$MERGE_LOG" ]]; then failure_digest >&"$ERR_FD"; fi
  log_status_line "$train_line"
  exit "$train_rc"
fi

# =============================================================================================
# Single-branch mode
# =============================================================================================
acquire_worktree "$BASE_SHA"

# 3. Merge candidate branch/commit onto BASE_SHA inside the merge worktree.
MERGED_SHA="$BASE_SHA"
if [[ -n "$STREAM_REF" && "$STREAM_SHA" != "$BASE_SHA" ]]; then
  if git -C "$WORKTREE_DIR" merge-base --is-ancestor "$STREAM_SHA" "$BASE_SHA" 2>/dev/null; then
    MERGED_SHA="$BASE_SHA"
  else
    merge_args_base
    merge_ok=1
    if [[ "$JSON_OUT" -eq 1 ]]; then
      git -C "$WORKTREE_DIR" "${MERGE_ARGS[@]}" "$STREAM_REF" >/dev/null 2>&1 || merge_ok=0
    else
      git -C "$WORKTREE_DIR" "${MERGE_ARGS[@]}" "$STREAM_REF" || merge_ok=0
    fi
    if (( merge_ok == 0 )); then
      git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || true
      elapsed=$(( $(date +%s) - t0 ))
      emit_result "CONFLICT" "false" "merge conflict merging '${STREAM_REF}' onto '${BASE_REF}'; base untouched" "$BASE_SHA" "$BASE_SHA" "$elapsed" "false"
      exit 1
    fi
    MERGED_SHA="$(git -C "$WORKTREE_DIR" rev-parse HEAD)"
  fi
fi

# 3b-4. Run the fast gate on the MERGED TREE (remote host via pool-scheduler when selected,
#       with auto-fallback to local if SSH is unreachable; fail-closed on non-zero gate exit).
gate_target="$(resolve_remote_gate_host)"
gate_rc=0
gate_ran_remote=0
if [[ "$gate_target" != "local" ]]; then
  if (( JSON_OUT == 0 )); then
    printf '== merge-stream: running fast gate on remote host %s (%s + %s -> %s)\n' \
      "$gate_target" "$BASE_REF" "${STREAM_REF:-$BASE_REF}" "${MERGED_SHA:0:8}"
  fi
  run_remote_gate_or_sibling "$gate_target" "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}" || gate_rc=$?
  gate_target="$REMOTE_GATE_HOST"
  if (( gate_rc == 0 )); then
    gate_ran_remote=1
    early_layer1_start "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"
  elif (( gate_rc == 75 )); then
    echo "merge-stream: notice — remote gate on '${gate_target}' unreachable; falling back to local gate" >&2
    gate_rc=0
  else
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "GATE_FAILED" "false" "remote merged-tree gate on '${gate_target}' exited ${gate_rc}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
    exit "$gate_rc"
  fi
fi

if (( gate_ran_remote == 0 )); then
  # 3b. Prepare build/ before worker-gate.sh.
  build_rc=0
  set +e
  prepare_build "$BASE_SHA" "$MERGED_SHA"
  build_rc=$?
  set -e
  if (( build_rc != 0 )); then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "GATE_FAILED" "false" "pre-gate npm run build exited ${build_rc}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
    exit "$build_rc"
  fi

  # 4. Run the fast gate on the MERGED TREE (never skipped for tests/docs-only branches); an engine/budgets
  #    integration promotion runs the Layer-1 flip gate alongside it (scripts/lib/merge-early-layer1.sh).
  early_layer1_start "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"
  if (( JSON_OUT == 0 )); then
    printf '== merge-stream: running fast gate on merged tree (%s + %s -> %s)\n' \
      "$BASE_REF" "${STREAM_REF:-$BASE_REF}" "${MERGED_SHA:0:8}"
  fi
  gate_rc=0
  run_gate "$BASE_SHA" || gate_rc=$?

  if (( gate_rc != 0 )); then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "GATE_FAILED" "false" "merged-tree gate exited ${gate_rc}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
    exit "$gate_rc"
  fi
fi

# Gate finished: free the merge-gate placement lease now (EXIT trap covers the early-exit paths).
release_merge_gate_lease

# 4.2 Early parallel Layer-1 flip gate verdict (integration promotions touching engine/budgets only).
l1_rc=0
early_layer1_collect || l1_rc=$?
if (( l1_rc != 0 )); then
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "GATE_FAILED" "false" "${EARLY_L1_REASON}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
    "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit "$l1_rc"
fi

# 4.5 Independent kernel review lane check (R3-05).
#     Fast no-op (<50ms) on non-kernel streams; blocks unreviewed confirmation-kernel diffs
#     unless --skip-kernel-review is explicitly passed (unit tests only).
if [[ "$SKIP_KERNEL_REVIEW" != "1" && "$MERGED_SHA" != "$BASE_SHA" ]]; then
  kr_rc=0
  run_kernel_review "$WORKTREE_DIR" "$BASE_SHA" || kr_rc=$?
  if (( kr_rc != 0 )); then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "KERNEL_REVIEW_FAILED" "false" "independent kernel review lane check exited ${kr_rc}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
    exit "$kr_rc"
  fi
fi

# 5. Dry-run returns PASS without advancing BASE_REF or clearing the lock.
if (( DRY_RUN == 1 )); then
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "PASS_DRY_RUN" "true" "merged tree passed gate (dry-run; base not updated)" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit 0
fi

# 5.2 Speculative pre-gate PASSED lock-free on SPEC_BASE. Only now take the merge lock, and only for
#     the base compare + stamp + fast-forward. CURR_BASE == SPEC_BASE lands immediately; a moved base
#     re-execs ONCE with the lock carried (re-merge + re-gate under the lock; never lands ungated).
SPEC_BASE="$BASE_SHA"
if [[ "$MERGED_SHA" != "$SPEC_BASE" ]]; then
  resolve_merge_lock_path
  if ! acquire_merge_lock; then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "LOCK_TIMEOUT" "false" "merge lock ${MERGE_LOCK_PATH} not acquired after ${MERGE_LOCK_WAIT_S}s (speculative gate PASSED); '${BASE_REF}' left untouched at ${SPEC_BASE:0:8}" "$SPEC_BASE" "$MERGED_SHA" "$elapsed" "false"
    exit 1
  fi
  CURR_BASE="$(git -C "$REPO_ROOT" rev-parse --verify "refs/heads/${BASE_REF}^{commit}" 2>/dev/null || true)"
  if [[ -n "$CURR_BASE" && "$CURR_BASE" != "$SPEC_BASE" ]]; then
    FF_STATUS="BASE_MOVED"
    FF_REASON="'${BASE_REF}' moved from ${SPEC_BASE:0:8} to ${CURR_BASE:0:8} while gate ran; re-run merge-stream.sh"
    retry_on_base_moved
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "$FF_STATUS" "false" "$FF_REASON" "$SPEC_BASE" "$MERGED_SHA" "$elapsed" "false"
    exit 1
  fi
  say "== merge-stream: speculative gate base ${SPEC_BASE:0:8} still current (merge lock: ${MERGE_LOCK_STATE:-disabled}, waited ${MERGE_LOCK_WAIT_S}s); stamping + fast-forwarding"
fi

# 5.3 Re-check main-red.lock AFTER the merge lock: main may have been locked red (CI failure,
#     ci-auto-heal, --set-red-lock) while this branch gated lock-free. Never land onto red main.
if red_lock_present; then
  release_merge_lock
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "BLOCKED_RED_MAIN" "false" "main became locked red while the gate ran (${LOCK_FILE}: $(red_lock_summary)); fix base and re-run with --clear-red-lock" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit 1
fi

# 5.5 + 6. Fast-forward BASE_REF ONLY on PASS (CAS check against concurrent base movement). The
#     refs/notes/merge-gate stamp (.githooks/reference-transaction verifies it) is written inside
#     fast_forward_base_locked, after the CAS check and before the ref update.
if ! fast_forward_base "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"; then
  retry_on_base_moved
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "$FF_STATUS" "false" "$FF_REASON" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit 1
fi

# 6.5 Atomically update host incremental `tsc` seed cache AFTER PASS + fast-forward
#     so subsequent worktrees and merge-stream runs start warm from latest base.
refresh_tsc_seed

# 7. Clear red-main lock ONLY after verifying green (KOVO_DEFER_RED_LOCK_CLEAR=1: the caller, e.g.
#    ci-auto-heal, clears it itself only after its `git push` succeeds).
LOCK_CLEARED="false"
if (( CLEAR_RED_LOCK == 1 )) && [[ "${KOVO_DEFER_RED_LOCK_CLEAR:-0}" != "1" ]] && red_lock_waived; then
  rm -f "$LOCK_FILE"
  LOCK_CLEARED="true"
fi

# 8. Refresh the live status block of priorities.md (best-effort, never fails the merge), then
#    fire-and-forget the incremental remote-pool sync of the new base (only when it actually moved).
sync_priorities
[[ "$MERGED_SHA" != "$BASE_SHA" ]] && sync_remote_main "$MERGED_SHA"
[[ "$MERGED_SHA" != "$BASE_SHA" ]] && post_landing_hooks

elapsed=$(( $(date +%s) - t0 ))
emit_result "PASS" "true" "merged tree passed gate and fast-forwarded ${BASE_REF}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "$LOCK_CLEARED"
exit 0
