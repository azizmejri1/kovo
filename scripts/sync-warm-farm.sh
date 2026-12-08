#!/usr/bin/env bash
# sync-warm-farm: synchronous incremental git-bundle sync of a local ref to the warm-farm checkouts
# (`<node>:~/guardian-lab/repo`). Companion to the fire-and-forget pool-wide
# scripts/sync-remote-main.mjs --async hook; this one blocks and reports, for `merge-stream.sh
# --sync-warm-farm` / `merge-batch.mjs --sync-warm-farm`.
#
# Default --all-pool: every headless node of the warm-farm topology (scripts/lib/warm-farm-topology.mjs:
# ~/.config/kovo/warm-farm-topology.json, else its deterministic fallback) is synced in turn, one status
# line per node, then one `sync-warm-farm: POOL ...` summary line (exit 0 all synced, 75 when some node
# was unreachable and none failed, 1 when any node failed). `--host <h>` (or $KOVO_WARM_FARM_HOST) syncs
# that single node only. Per node:
#   1. ONE `ssh -o BatchMode=yes` call reads the remote `HEAD` SHA (+ bare/non-bare).
#   2. remote HEAD == local <ref>                     -> ALREADY_SYNCED (exit 0, 0 bytes).
#      remote HEAD is an ancestor of local <ref>      -> incremental bundle `<remoteSha>..<ref>` (~KBs).
#      local <ref> is an ancestor of remote HEAD      -> REMOTE_AHEAD (never rewinds; exit 1).
#      remote HEAD known locally but diverged        -> NON_FAST_FORWARD (exit 1, nothing sent).
#      remote HEAD unknown locally / unborn            -> full bundle of <ref>.
#   3. The bundle streams over ssh stdin into `<git-dir>/kovo-warm-sync.<pid>.bundle` on the remote,
#      is verified, fetched into refs/kovo-warm-sync/<ref>, then the remote HEAD is CAS-checked against
#      the SHA read in step 1 (a concurrent remote move fails closed) and FAST-FORWARD-ONLY checked
#      (remote HEAD unborn, or `git merge-base --is-ancestor <remoteHead> <sha>` on the remote) before
#      `git reset --hard <sha>` (bare repos: `git update-ref HEAD <new> <old>`). Unrelated/diverged
#      remote history fails closed with NON_FAST_FORWARD (no reset) unless --force is passed.
#
# Bundles carry committed history only: no untracked files, no working-tree state, no secrets. Local
# scratch lives under ${KOVO_TMPDIR:-~/.cache/kovo/tmp} (never /tmp) and is removed on exit.
#
# Usage: bash scripts/sync-warm-farm.sh [--all-pool | --host <node>] [--remote-repo ~/guardian-lab/repo]
#                                       [--ref main] [--dry-run] [--force]
# Env:   KOVO_WARM_FARM_HOST (single-host mode), KOVO_REMOTE_REPO_DIR (default remote repo),
#        KOVO_WARM_FARM_TOPOLOGY (topology file), KOVO_SSH_BIN (ssh binary; tests inject a local shim),
#        KOVO_SSH_CONNECT_TIMEOUT (default 5)
# Output: one `sync-warm-farm: <STATUS> key=value...` line per node on stdout (+ the POOL line in --all-pool).
#         STATUS = ALREADY_SYNCED | SYNCED | PLAN | REMOTE_AHEAD | NON_FAST_FORWARD | UNREACHABLE | FAILED
# Exit:  0 synced / already synced / dry-run plan, 1 sync failure / REMOTE_AHEAD / NON_FAST_FORWARD, 2 usage,
#        75 host unreachable (ssh exit 255; callers treat it as a non-fatal warning).
set -euo pipefail

HOST="${KOVO_WARM_FARM_HOST:-}"  # non-empty -> single-host mode; empty -> --all-pool (default)
HOST_FLAG=0
ALL_POOL_FLAG=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REMOTE_REPO="${KOVO_REMOTE_REPO_DIR:-~/guardian-lab/repo}"
REF="main"
DRY_RUN=0
FORCE=0  # --force: allow overwriting unrelated/diverged remote history (never REMOTE_AHEAD rewinds)
SSH_BIN="${KOVO_SSH_BIN:-ssh}"
CONNECT_TIMEOUT="${KOVO_SSH_CONNECT_TIMEOUT:-5}"
UNREACHABLE_EXIT=75

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die_usage() { printf 'sync-warm-farm: %s\n' "$1" >&2; exit 2; }
emit() { printf 'sync-warm-farm: %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="${2:-}"; HOST_FLAG=1; [[ $# -ge 2 ]] || die_usage "--host requires a value"; shift 2 ;;
    --host=*) HOST="${1#--host=}"; HOST_FLAG=1; shift ;;
    --all-pool) ALL_POOL_FLAG=1; shift ;;
    --remote-repo) REMOTE_REPO="${2:-}"; [[ $# -ge 2 ]] || die_usage "--remote-repo requires a value"; shift 2 ;;
    --remote-repo=*) REMOTE_REPO="${1#--remote-repo=}"; shift ;;
    --ref) REF="${2:-}"; [[ $# -ge 2 ]] || die_usage "--ref requires a value"; shift 2 ;;
    --ref=*) REF="${1#--ref=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die_usage "unknown argument: $1" ;;
  esac
done

(( HOST_FLAG == 0 || ALL_POOL_FLAG == 0 )) || die_usage "--all-pool and --host are mutually exclusive"
ALL_POOL=0
if (( ALL_POOL_FLAG == 1 )) || { (( HOST_FLAG == 0 )) && [[ -z "$HOST" ]]; }; then ALL_POOL=1; fi
(( ALL_POOL == 1 )) || [[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$ ]] || die_usage "invalid --host '${HOST}'"
# Remote path is interpolated into a remote shell command: absolute or ~/-relative, safe charset only.
[[ "$REMOTE_REPO" =~ ^(/|~/)[A-Za-z0-9._/+-]*$ && "$REMOTE_REPO" != *..* ]] || die_usage "invalid --remote-repo '${REMOTE_REPO}' (absolute or ~/ path, [A-Za-z0-9._/+-])"
[[ "$REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$ ]] && git check-ref-format --allow-onelevel "$REF" \
  || die_usage "invalid --ref '${REF}'"
[[ "$CONNECT_TIMEOUT" =~ ^[0-9]+$ ]] || CONNECT_TIMEOUT=5

LOCAL_SHA="$(git rev-parse --verify --quiet "${REF}^{commit}" 2>/dev/null || true)"
[[ -n "$LOCAL_SHA" ]] || die_usage "local ref '${REF}' does not resolve to a commit"
REF_FULL="$(git rev-parse --symbolic-full-name "$REF" 2>/dev/null || true)"
[[ "$REF_FULL" == refs/* ]] || REF_FULL="refs/heads/${REF}"

if (( ALL_POOL == 1 )); then
  # --all-pool: re-run this script once per headless topology node (sequential, so status lines stay ordered).
  topo_rc=0
  NODES="$(node "${SCRIPT_DIR}/lib/warm-farm-topology.mjs" nodes 2>&1)" || topo_rc=$?
  if (( topo_rc != 0 )) || [[ -z "${NODES//[[:space:]]/}" ]]; then
    why="$(printf '%s' "$NODES" | tail -n1 | tr -c 'A-Za-z0-9._:/-' '_' | cut -c1-160)"
    emit "FAILED pool reason=topology-unresolved rc=${topo_rc} detail=${why:-empty}"
    exit 1
  fi
  pass=(--remote-repo "$REMOTE_REPO" --ref "$REF")
  (( DRY_RUN == 1 )) && pass+=(--dry-run)
  (( FORCE == 1 )) && pass+=(--force)
  ok=0 unreachable=0 failed=0 hosts=""
  while IFS= read -r node; do
    [[ -n "$node" ]] || continue
    hosts+="${hosts:+,}${node}"
    rc=0
    KOVO_WARM_FARM_HOST="" bash "${BASH_SOURCE[0]}" --host "$node" "${pass[@]}" </dev/null || rc=$?
    case "$rc" in
      0) ok=$((ok + 1)) ;;
      "$UNREACHABLE_EXIT") unreachable=$((unreachable + 1)) ;;
      *) failed=$((failed + 1)) ;;
    esac
  done <<<"$NODES"
  emit "POOL hosts=${hosts} ok=${ok} unreachable=${unreachable} failed=${failed}"
  (( failed == 0 )) || exit 1
  (( unreachable == 0 )) || exit "$UNREACHABLE_EXIT"
  exit 0
fi

# `~/x` -> "$HOME"/'x' on the remote (the remote shell expands its own $HOME).
if [[ "$REMOTE_REPO" == "~/"* ]]; then
  REMOTE_CD="\"\$HOME\"/'${REMOTE_REPO#\~/}'"
else
  REMOTE_CD="'${REMOTE_REPO}'"
fi

remote() { "$SSH_BIN" -o BatchMode=yes -o ConnectTimeout="$CONNECT_TIMEOUT" -- "$HOST" "$1"; }

# 1. Remote state: "<head-sha|-> <bare:true|false>".
probe_rc=0
probe="$(remote "cd ${REMOTE_CD} && printf '%s %s\n' \"\$(git rev-parse --verify --quiet 'HEAD^{commit}' || echo -)\" \"\$(git rev-parse --is-bare-repository)\"" </dev/null 2>/dev/null)" || probe_rc=$?
if (( probe_rc == 255 )); then
  emit "UNREACHABLE host=${HOST} reason=ssh-exit-255"
  exit "$UNREACHABLE_EXIT"
fi
read -r REMOTE_SHA REMOTE_BARE <<<"${probe:-}" || true
if (( probe_rc != 0 )) || [[ ! "${REMOTE_SHA:-}" =~ ^([0-9a-f]{40}|[0-9a-f]{64}|-)$ ]]; then
  emit "FAILED host=${HOST} reason=remote-probe-failed rc=${probe_rc} repo=${REMOTE_REPO}"
  exit 1
fi

if [[ "$REMOTE_SHA" == "$LOCAL_SHA" ]]; then
  emit "ALREADY_SYNCED host=${HOST} ref=${REF} sha=${LOCAL_SHA:0:12} bytes=0"
  exit 0
fi

# 2. Plan.
MODE="full"
if [[ "$REMOTE_SHA" != "-" ]] && git cat-file -e "${REMOTE_SHA}^{commit}" 2>/dev/null; then
  if git merge-base --is-ancestor "$REMOTE_SHA" "$LOCAL_SHA"; then
    MODE="incremental"
  elif git merge-base --is-ancestor "$LOCAL_SHA" "$REMOTE_SHA"; then
    emit "REMOTE_AHEAD host=${HOST} ref=${REF} local=${LOCAL_SHA:0:12} remote=${REMOTE_SHA:0:12} (never rewinds)"
    exit 1
  elif (( FORCE == 0 )); then
    emit "NON_FAST_FORWARD host=${HOST} ref=${REF} local=${LOCAL_SHA:0:12} remote=${REMOTE_SHA:0:12} reason=non_fast_forward (diverged; pass --force to overwrite)"
    exit 1
  fi
fi
REMOTE_SHORT="$([[ "$REMOTE_SHA" == "-" ]] && echo none || echo "${REMOTE_SHA:0:12}")"
if (( DRY_RUN == 1 )); then
  if [[ "$MODE" == "incremental" ]]; then
    range="${REMOTE_SHA:0:12}..${REF}"
    commits="$(git rev-list --count "${REMOTE_SHA}..${LOCAL_SHA}")"
  else
    range="${REF}"
    commits="$(git rev-list --count "$LOCAL_SHA")"
  fi
  emit "PLAN host=${HOST} ref=${REF} mode=${MODE} remote=${REMOTE_SHORT} local=${LOCAL_SHA:0:12} range=${range} commits=${commits} repo=${REMOTE_REPO} (dry-run: nothing sent)"
  exit 0
fi

# 3. Bundle locally (scratch off /tmp), stream over ssh stdin, verify + fetch + CAS reset remotely.
TMP_ROOT="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"
mkdir -p "$TMP_ROOT"
WORK="$(mktemp -d "${TMP_ROOT%/}/sync-warm-farm.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
BUNDLE="${WORK}/sync.bundle"
BUNDLE_ARGS=("$REF_FULL")
[[ "$MODE" == "incremental" ]] && BUNDLE_ARGS=("^${REMOTE_SHA}" "$REF_FULL")
if ! git bundle create "$BUNDLE" "${BUNDLE_ARGS[@]}" >/dev/null 2>&1; then
  emit "FAILED host=${HOST} ref=${REF} mode=${MODE} reason=local-bundle-create-failed"
  exit 1
fi
BYTES="$(wc -c <"$BUNDLE" | tr -d ' ')"

OLD="$([[ "$REMOTE_SHA" == "-" ]] && echo "" || echo "$REMOTE_SHA")"
SYNC_REF="refs/kovo-warm-sync/${REF}"
# Fast-forward-only guard (runs remotely, after the fetch so unknown-locally remote heads are checkable):
# remote HEAD must be unborn or an ancestor of the bundle tip, else exit 5 with zero reset.
FF_GUARD=''
if (( FORCE == 0 )); then
  FF_GUARD='[ -z "$cur" ] || git merge-base --is-ancestor "$cur" '"'${LOCAL_SHA}'"' || '\
'{ git update-ref -d '"'${SYNC_REF}'"' || true; echo non_fast_forward >&2; exit 5; }; '
fi
if [[ "$REMOTE_BARE" == "true" ]]; then
  APPLY="git update-ref HEAD '${LOCAL_SHA}'${OLD:+ '${OLD}'}"
else
  APPLY="git reset -q --hard '${LOCAL_SHA}'"
fi
# shellcheck disable=SC2016 # $vars below expand on the REMOTE host
REMOTE_SCRIPT='set -e; cd '"${REMOTE_CD}"'; b="$(git rev-parse --absolute-git-dir)/kovo-warm-sync.$$.bundle"; '\
'trap '"'"'rm -f "$b"'"'"' EXIT; cat >"$b"; git bundle verify -q "$b" >/dev/null 2>&1; '\
'git fetch -q --no-tags --force "$b" '"'${REF_FULL}:${SYNC_REF}'"'; '\
'cur="$(git rev-parse --verify --quiet "HEAD^{commit}" || true)"; '\
'[ "$cur" = '"'${OLD}'"' ] || { echo "remote_moved:$cur" >&2; exit 3; }; '\
'[ "$(git rev-parse '"'${SYNC_REF}'"')" = '"'${LOCAL_SHA}'"' ] || { echo bundle_tip_mismatch >&2; exit 4; }; '\
"${FF_GUARD}${APPLY}"

apply_rc=0
remote "$REMOTE_SCRIPT" <"$BUNDLE" >/dev/null 2>"${WORK}/remote.err" || apply_rc=$?
if (( apply_rc == 255 )); then
  emit "UNREACHABLE host=${HOST} reason=ssh-exit-255-during-apply mode=${MODE}"
  exit "$UNREACHABLE_EXIT"
fi
if (( apply_rc == 5 )); then
  emit "NON_FAST_FORWARD host=${HOST} ref=${REF} mode=${MODE} remote=${REMOTE_SHORT} local=${LOCAL_SHA:0:12} reason=non_fast_forward (unrelated remote history; pass --force to overwrite)"
  exit 1
fi
if (( apply_rc != 0 )); then
  reason="$(tail -n1 "${WORK}/remote.err" 2>/dev/null | tr -c 'A-Za-z0-9._:/-' '_' | cut -c1-120)"
  emit "FAILED host=${HOST} ref=${REF} mode=${MODE} rc=${apply_rc} reason=${reason:-remote-apply-failed}"
  exit 1
fi
emit "SYNCED host=${HOST} ref=${REF} mode=${MODE} ${REMOTE_SHORT}..${LOCAL_SHA:0:12} bytes=${BYTES}"
