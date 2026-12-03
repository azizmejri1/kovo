#!/usr/bin/env bash
# remote-lab-exec.sh — delegate heavy KVM OSS dogfood runs (scripts/oss-dogfood-vm.sh) and kovo-bench runs
# (scripts/kovo-bench.ts) to a second Linux lab box over SSH (e.g. Tailscale SSH) with one `--host <alias>`.
#
# Secret hygiene (the whole point of this wrapper):
#   * Repo sync: the committed HEAD only, as a `git bundle` streamed over SSH stdin (incremental when the lab
#     box already holds an ancestor). No git remote credentials on the lab box; untracked/ignored/secret files
#     never leave this machine. The lab checkout is force-checked-out at the exact SHA and `git clean`ed.
#   * OpenRouter key: the local 0600 key FILE is streamed over SSH stdin into a remote mktemp 0600 file inside a
#     0700 dir, removed by a remote `trap ... EXIT`. Never on argv, never in env, never printed, never read into a
#     local shell variable.
#   * Remote scripts travel as base64 in the SSH command (no secrets in them); values are `printf %q`-quoted and
#     the host alias is validated strictly (`ssh ... -- <host>`), so no ssh option / shell injection is possible.
#   * Model profiles (multi-profile mode, the default when $KOVO_DATA_DIR holds >= 1 enabled profile with an owner-only
#     credential and no --key-file / --single-openrouter / --model is given): every enabled profile + its secret is
#     serialized in memory by a local node:sqlite reader and piped straight into SSH stdin, landing in a remote 0600
#     bundle file in the same trap-removed 0700 dir; --run-oss hands it to oss-dogfood-vm.sh --profiles-bundle and
#     --run-bench seeds it into the ephemeral data dir. Only profile names/priorities are ever printed.
#   * Only secret-free result files come back: scorecard.json (--run-oss) or report.json + findings.json
#     (--run-bench), written 0600 into a 0700 local --out-dir outside any git working tree.
#
# Usage:
#   bash scripts/remote-lab-exec.sh --host <alias> --check
#   bash scripts/remote-lab-exec.sh --host <alias> --sync-repo
#   bash scripts/remote-lab-exec.sh --host <alias> --run-oss --target <name> [oss-dogfood-vm.sh flags]
#   bash scripts/remote-lab-exec.sh --host <alias> --run-bench --suite <suite> [kovo-bench run flags]
#   (add --dry-run to any of them to print the JSON plan without SSH, key reads, or disk writes)
#
# Exit codes: 0 ok, 1 runtime/remote failure, 2 invalid arguments, 3 missing prerequisites / --check failed.

set -euo pipefail
umask 077

LAB_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
LAB_REPO_ROOT="$(cd -- "$LAB_SCRIPT_DIR/.." && pwd -P)"

# Single authoritative primitives: need_value/usage_error/die, OpenRouter key discovery + 0600 assertion
# (release-smoke-vm.sh) and the out-dir-outside-git guard (oss-dogfood-vm.sh). Sourcing never runs their main.
# shellcheck source=oss-dogfood-vm.sh
source "$LAB_SCRIPT_DIR/oss-dogfood-vm.sh"

readonly LAB_NAME="remote-lab-exec"
# Strict alias: [A-Za-z0-9._@-] only (no spaces, '=', shell metacharacters) and never a leading '-' / '.'.
readonly LAB_HOST_RE='^[A-Za-z0-9][A-Za-z0-9._@-]{0,252}$'
readonly LAB_REMOTE_DIR_RE='^(~|~/[A-Za-z0-9._/-]+|/[A-Za-z0-9._-][A-Za-z0-9._/-]*)$'
readonly LAB_VALUE_RE='^[A-Za-z0-9][A-Za-z0-9._:/@+,=-]{0,255}$'
readonly LAB_SEGMENT_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
readonly LAB_SSH_BIN_RE='^[A-Za-z0-9._/-]+$'
readonly LAB_KEY_TRANSFER="ssh-stdin-0600-ephemeral"
readonly LAB_KEY_MAX_BYTES=8192
readonly LAB_BUNDLE_MAX_BYTES=262144
readonly LAB_PULL_MAX_BYTES=67108864
readonly LAB_MIN_MEM_GIB=13
readonly LAB_MIN_DISK_GIB=60
readonly LAB_DEFAULT_REMOTE_DIR="~/guardian-lab"
# Flags forwarded verbatim to the remote scripts/oss-dogfood-vm.sh (re-validated there).
readonly LAB_OSS_VALUE_FLAGS=(--target --ref --personas --kovo-image --worker-image --source-repo --compose-ref
  --budget-usd --duration-min --budget-requests --model --ram-mb --cpus --disk-gb)
readonly LAB_OSS_BOOL_FLAGS=(--lead-market --matrix-sweep --policy-leads --browser-discovery --rebuild-base)
# Flags forwarded verbatim to the remote `node scripts/kovo-bench.ts run` (re-validated there).
readonly LAB_BENCH_VALUE_FLAGS=(--tier --suite --mode --split --case --target --seed --timeout-sec --budget-usd
  --profile-filter --concurrency)

LAB_HOST=""
LAB_MODE=""
LAB_REMOTE_DIR="$LAB_DEFAULT_REMOTE_DIR"
LAB_DRY_RUN=0
LAB_NO_SYNC=0
LAB_OUT_DIR=""
LAB_FWD=()
LAB_NEEDS_KEY=0
LAB_KEY_SOURCE=""
LAB_PROFILE_MODE="none"
LAB_SINGLE_OPENROUTER=0
LAB_PROFILES_DIR=""
LAB_PROFILE_MANIFEST=""
LAB_BENCH_MODE="no-llm"
LAB_CASSETTE=""
LAB_SHA=""
LAB_DIRTY=false
LAB_RUN_ID=""
LAB_SSH_CMD=()

log() { printf '[%s] %s\n' "$LAB_NAME" "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: bash scripts/remote-lab-exec.sh --host <alias> <mode> [options] [forwarded flags]

Delegate heavy KVM OSS dogfood / kovo-bench runs to a second Linux lab box over SSH (e.g. Tailscale SSH).
Setup guide: docs/remote-lab-box.md.

Modes (exactly one):
  --check                  Probe the lab box: SSH reachability, /dev/kvm, docker, qemu-system-x86_64, xorriso,
                           git/node/jq, free RAM, free disk under ~/.cache, cached 0444 golden VM base, synced SHA.
  --sync-repo              Stream the committed HEAD as a git bundle over SSH stdin and check out that exact SHA
                           in <remote-dir>/repo (no git credentials on the lab box; untracked files never sent).
  --run-oss                Sync (unless --no-sync), stream the OpenRouter key over SSH stdin into a remote 0600
                           ephemeral file (remote trap removes it), run
                           TMPDIR="$HOME/.cache/kovo/vm-tmp" bash scripts/oss-dogfood-vm.sh <forwarded flags>
                           --key-file <ephemeral>, then pull ONLY scorecard.json into --out-dir (0600).
                           Forwarded: --target (required) --ref --personas --kovo-image --worker-image
                           --source-repo --compose-ref --budget-usd --duration-min --budget-requests --model
                           --ram-mb --cpus --disk-gb --lead-market --matrix-sweep --policy-leads
                           --browser-discovery --rebuild-base
  --run-bench              Sync (unless --no-sync), `npm ci --ignore-scripts` when package-lock.json changed, stream
                           the key only for --mode agentic|both (seeded into an ephemeral remote data dir), run
                           node scripts/kovo-bench.ts run <forwarded flags>, then pull report.json + findings.json.
                           Forwarded: --suite (required) --tier --mode --split --case --target --seed
                           --timeout-sec --budget-usd --profile-filter --concurrency
                           --record-cassettes <name> records into <remote run dir>/<name> on the lab box.

Options:
  --host <alias>           SSH alias / Tailscale MagicDNS name ([A-Za-z0-9._@-], no leading '-'). Required.
  --remote-dir <path>      Lab working root (default: ~/guardian-lab): repo/ checkout + runs/<run-id>/ outputs.
  --out-dir <dir>          Local dir for pulled results (default: ~/.config/kovo/remote-lab/<host>/<run-id>),
                           created 0700; must be OUTSIDE any git working tree.
  --key-file <path>        Local owner-only (0600) OpenRouter key file. Default: $KOVO_OPENROUTER_KEY_FILE, else the
                           enabled OpenRouter profile credential in $KOVO_DATA_DIR (~/guardian-data)/credentials/.
                           Passing it selects single-openrouter seeding.
  --profiles-from-data-dir <dir>
                           Force multi-profile seeding from <dir>/kovo.sqlite (default when $KOVO_DATA_DIR holds >= 1
                           enabled profile with an owner-only credential): every enabled profile, priority DESC, is
                           streamed as one bundle over SSH stdin into a remote 0600 ephemeral file (trap-removed).
  --single-openrouter      Force the legacy single OpenRouter key (also implied by --key-file and --run-oss --model).
  --no-sync                Skip the repo sync (run whatever is checked out on the lab box).
  --dry-run                Print the JSON plan (host, mode, remoteDir, commands, keyTransfer, ...) and exit:
                           no SSH, no key read, no local or remote disk writes.
  -h, --help               Show this help.

Environment: KOVO_LAB_SSH overrides the ssh binary (default: ssh; always run with BatchMode=yes).
Exit codes: 0 ok, 1 runtime/remote failure, 2 invalid arguments, 3 missing prerequisites / --check failed.
EOF
}

# ---------------------------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------------------------

lab_in_list() {
  local needle="$1" item
  shift
  for item in "$@"; do [[ "$item" == "$needle" ]] && return 0; done
  return 1
}

lab_set_mode() {
  [[ -z "$LAB_MODE" || "$LAB_MODE" == "$1" ]] || usage_error "Choose exactly one mode (--$LAB_MODE vs --$1)."
  LAB_MODE="$1"
}

lab_forward_value() {
  local flag="$1" value="${2-}"
  need_value "$flag" "$value"
  [[ "$value" =~ $LAB_VALUE_RE && "$value" != *..* ]] || usage_error "Invalid value for $flag (allowed: [A-Za-z0-9._:/@+,=-], no leading '-', no '..')."
  LAB_FWD+=("$flag" "$value")
}

lab_parse_args() {
  local arg
  # Pass 1: the mode decides which forwarded flags are legal (values can never look like a mode flag).
  for arg in "$@"; do
    case "$arg" in
      --check) lab_set_mode check ;;
      --sync-repo) lab_set_mode sync-repo ;;
      --run-oss) lab_set_mode run-oss ;;
      --run-bench) lab_set_mode run-bench ;;
      -h|--help) usage; exit 0 ;;
    esac
  done
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check|--sync-repo|--run-oss|--run-bench) shift ;;
      --host) need_value "$1" "${2-}"; LAB_HOST="$2"; shift 2 ;;
      --remote-dir) need_value "$1" "${2-}"; LAB_REMOTE_DIR="$2"; shift 2 ;;
      --out-dir) need_value "$1" "${2-}"; LAB_OUT_DIR="$2"; shift 2 ;;
      --key-file) need_value "$1" "${2-}"; KEY_FILE="$2"; shift 2 ;;
      --profiles-from-data-dir) need_value "$1" "${2-}"; LAB_PROFILES_DIR="$2"; shift 2 ;;
      --single-openrouter) LAB_SINGLE_OPENROUTER=1; shift ;;
      --profiles-bundle) usage_error "--profiles-bundle is managed by remote-lab-exec on the lab box and cannot be forwarded." ;;
      --no-sync) LAB_NO_SYNC=1; shift ;;
      --dry-run) LAB_DRY_RUN=1; shift ;;
      *)
        if [[ "$LAB_MODE" == run-oss ]]; then
          if lab_in_list "$1" "${LAB_OSS_VALUE_FLAGS[@]}"; then lab_forward_value "$1" "${2-}"; shift 2; continue; fi
          if lab_in_list "$1" "${LAB_OSS_BOOL_FLAGS[@]}"; then LAB_FWD+=("$1"); shift; continue; fi
          case "$1" in
            --local-tarball) usage_error "--local-tarball is a local path and cannot be used with --host; load images on the lab box or use a registry." ;;
            --list-targets|--check-prereqs) usage_error "$1 is not a remote run; use --check (or run it locally)." ;;
          esac
        elif [[ "$LAB_MODE" == run-bench ]]; then
          if lab_in_list "$1" "${LAB_BENCH_VALUE_FLAGS[@]}"; then
            lab_forward_value "$1" "${2-}"
            [[ "$1" == --mode ]] && LAB_BENCH_MODE="$2"
            shift 2
            continue
          fi
          case "$1" in
            --record-cassettes)
              need_value "$1" "${2-}"
              [[ "$2" =~ $LAB_SEGMENT_RE ]] || usage_error "--record-cassettes takes a single dir name ([A-Za-z0-9._-]) under the remote run dir."
              LAB_CASSETTE="$2"; shift 2; continue ;;
            --data-dir|--checkout-root|--playback-cassettes)
              usage_error "$1 is managed by remote-lab-exec on the lab box and cannot be forwarded." ;;
          esac
        fi
        usage_error "Unknown argument for mode '${LAB_MODE:-none}': $1"
        ;;
    esac
  done
}

# Mirrors oss-dogfood-vm.sh oss_resolve_profile_seed_mode on the LOCAL side (the lab box never sees $KOVO_DATA_DIR):
# explicit single-profile signals keep the legacy key path; otherwise the local data dir's enabled profiles win.
lab_resolve_profile_mode() {
  local explicit_single=0 count=0
  if [[ -n "$KEY_FILE" || -n "${KOVO_OPENROUTER_KEY_FILE:-}" || "$LAB_SINGLE_OPENROUTER" -eq 1 ]]; then explicit_single=1; fi
  if [[ "$LAB_MODE" == run-oss ]] && lab_in_list --model "${LAB_FWD[@]}"; then explicit_single=1; fi
  if [[ -n "$LAB_PROFILES_DIR" ]]; then
    [[ "$explicit_single" -eq 0 ]] \
      || usage_error "--profiles-from-data-dir cannot be combined with --key-file / \$KOVO_OPENROUTER_KEY_FILE / --single-openrouter / --model."
    [[ "$LAB_PROFILES_DIR" != *$'\n'* ]] || usage_error "Invalid --profiles-from-data-dir path."
    command -v node >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 \
      || { log "--profiles-from-data-dir needs node (node:sqlite) and jq locally."; exit 3; }
    LAB_PROFILE_MANIFEST="$(oss_profile_manifest "$LAB_PROFILES_DIR")"
    count="$(jq -r '.profiles | length' <<<"${LAB_PROFILE_MANIFEST:-"{}"}" 2>/dev/null || echo 0)"
    if [[ ! "$count" =~ ^[0-9]+$ ]] || (( count < 1 )); then
      log "--profiles-from-data-dir $LAB_PROFILES_DIR: no enabled model profile with a readable owner-only credential."
      exit 3
    fi
    LAB_PROFILE_MODE="multi-profile"
    LAB_KEY_SOURCE="--profiles-from-data-dir enabled model profiles (multi-profile bundle, priority DESC)"
    return 0
  fi
  if [[ "$explicit_single" -eq 0 ]]; then
    LAB_PROFILE_MANIFEST="$(oss_profile_manifest "$KOVO_HOST_DATA_DIR")"
    count="$(jq -r '.profiles | length' <<<"${LAB_PROFILE_MANIFEST:-"{}"}" 2>/dev/null || echo 0)"
    if [[ "$count" =~ ^[0-9]+$ ]] && (( count >= 1 )); then
      LAB_PROFILES_DIR="$KOVO_HOST_DATA_DIR"
      LAB_PROFILE_MODE="multi-profile"
      LAB_KEY_SOURCE="KOVO_DATA_DIR enabled model profiles (multi-profile bundle, priority DESC)"
      return 0
    fi
  fi
  LAB_PROFILE_MANIFEST=""
  LAB_PROFILE_MODE="single-openrouter"
}

lab_validate_args() {
  [[ -n "$LAB_HOST" ]] || usage_error "--host <alias> is required."
  [[ "$LAB_HOST" =~ $LAB_HOST_RE && "$LAB_HOST" != *..* ]] \
    || usage_error "Invalid --host (expected an SSH alias matching [A-Za-z0-9._@-], no leading '-')."
  [[ -n "$LAB_MODE" ]] || usage_error "Choose a mode: --check | --sync-repo | --run-oss | --run-bench."
  [[ "$LAB_REMOTE_DIR" =~ $LAB_REMOTE_DIR_RE && "/$LAB_REMOTE_DIR/" != */../* && "/$LAB_REMOTE_DIR/" != */./* ]] \
    || usage_error "Invalid --remote-dir (expected ~, ~/<path>, or /<path> with [A-Za-z0-9._/-] and no '.'/'..' segments)."
  local ssh_bin="${KOVO_LAB_SSH:-ssh}"
  [[ "$ssh_bin" =~ $LAB_SSH_BIN_RE ]] || usage_error "Invalid KOVO_LAB_SSH."
  LAB_SSH_CMD=("$ssh_bin" -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=30 -o ServerAliveCountMax=6)

  case "$LAB_MODE" in
    run-oss)
      lab_in_list --target "${LAB_FWD[@]}" || usage_error "--run-oss requires --target <name>."
      LAB_NEEDS_KEY=1
      ;;
    run-bench)
      lab_in_list --suite "${LAB_FWD[@]}" || usage_error "--run-bench requires --suite <suite>."
      case "$LAB_BENCH_MODE" in *agentic*|*both*) LAB_NEEDS_KEY=1 ;; esac
      if [[ -n "$LAB_CASSETTE" && "$LAB_NEEDS_KEY" -eq 0 ]]; then usage_error "--record-cassettes needs --mode agentic|both."; fi
      ;;
    *)
      [[ "$LAB_NO_SYNC" -eq 0 && -z "$LAB_OUT_DIR" && -z "$KEY_FILE" && -z "$LAB_PROFILES_DIR" && "$LAB_SINGLE_OPENROUTER" -eq 0 ]] \
        || usage_error "--no-sync / --out-dir / --key-file / --profiles-from-data-dir / --single-openrouter only apply to --run-oss / --run-bench."
      ;;
  esac

  if [[ "$LAB_NEEDS_KEY" -eq 0 && ( -n "$LAB_PROFILES_DIR" || "$LAB_SINGLE_OPENROUTER" -eq 1 ) ]]; then
    usage_error "--profiles-from-data-dir / --single-openrouter need --run-oss or --run-bench --mode agentic|both."
  fi
  if [[ "$LAB_NEEDS_KEY" -eq 1 ]]; then
    [[ "$KEY_FILE" != *$'\n'* ]] || usage_error "Invalid --key-file path."
    lab_resolve_profile_mode
  fi
  if [[ "$LAB_NEEDS_KEY" -eq 1 && "$LAB_PROFILE_MODE" == single-openrouter ]]; then
    if [[ -n "$KEY_FILE" ]]; then
      LAB_KEY_SOURCE="--key-file"
    elif [[ -n "${KOVO_OPENROUTER_KEY_FILE:-}" ]]; then
      [[ "$KOVO_OPENROUTER_KEY_FILE" != *$'\n'* ]] || usage_error "Invalid KOVO_OPENROUTER_KEY_FILE path."
      KEY_FILE="$KOVO_OPENROUTER_KEY_FILE"
      LAB_KEY_SOURCE="KOVO_OPENROUTER_KEY_FILE"
    else
      LAB_KEY_SOURCE="KOVO_DATA_DIR enabled OpenRouter profile credential (auto-discovered at run time)"
    fi
  fi

  command -v git >/dev/null 2>&1 || { log "git is required locally."; exit 3; }
  command -v jq >/dev/null 2>&1 || { log "jq is required locally."; exit 3; }
  LAB_SHA="$(git -C "$LAB_REPO_ROOT" rev-parse --verify -q 'HEAD^{commit}')" || die "Cannot resolve HEAD in $LAB_REPO_ROOT."
  if [[ -n "$(git -C "$LAB_REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]]; then LAB_DIRTY=true; fi

  local suffix=""
  [[ "$LAB_MODE" == run-* ]] && suffix="-$(lab_fwd_value --target || lab_fwd_value --suite || true)"
  suffix="${suffix//[^A-Za-z0-9._-]/_}"
  LAB_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${LAB_MODE#run-}${suffix:0:40}-${LAB_SHA:0:12}-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')"
  if [[ "$LAB_MODE" == run-* ]]; then
    [[ -n "$LAB_OUT_DIR" ]] || LAB_OUT_DIR="$HOME/.config/kovo/remote-lab/$LAB_HOST/$LAB_RUN_ID"
    [[ "$LAB_OUT_DIR" != *$'\n'* ]] || usage_error "Invalid --out-dir."
    LAB_OUT_DIR="$(realpath -m -- "$LAB_OUT_DIR")"
    assert_out_dir_outside_git "$LAB_OUT_DIR"
  fi
}

# First value of a forwarded flag (non-zero when absent).
lab_fwd_value() {
  local i
  for (( i = 0; i + 1 < ${#LAB_FWD[@]}; i++ )); do
    if [[ "${LAB_FWD[$i]}" == "$1" ]]; then printf '%s' "${LAB_FWD[$((i + 1))]}"; return 0; fi
  done
  return 1
}

# ---------------------------------------------------------------------------------------------
# Remote execution (scripts travel base64-encoded; POSIX-shell-safe: bash/zsh/dash/fish login shells)
# ---------------------------------------------------------------------------------------------

lab_remote_cmd() {
  local b64
  b64="$(printf '%s' "$1" | base64 -w0)"
  printf '%s' "bash -c 'eval \"\$(printf %s \"\$0\" | base64 -d)\"' $b64"
}

# Runs a remote bash script on the lab box; stdin/stdout/stderr pass through. Returns the remote exit code.
lab_ssh() {
  "${LAB_SSH_CMD[@]}" -- "$LAB_HOST" "$(lab_remote_cmd "$1")"
}

lab_remote_prelude() {
  printf 'set -euo pipefail\numask 077\n'
  printf 'LAB_REMOTE_DIR_RAW=%q\nLAB_SHA=%q\nLAB_RUN_ID=%q\n' "$LAB_REMOTE_DIR" "$LAB_SHA" "$LAB_RUN_ID"
  cat <<'EOF'
case "$LAB_REMOTE_DIR_RAW" in
  "~") LAB_REMOTE_DIR="$HOME" ;;
  "~/"*) LAB_REMOTE_DIR="$HOME/${LAB_REMOTE_DIR_RAW#\~/}" ;;
  *) LAB_REMOTE_DIR="$LAB_REMOTE_DIR_RAW" ;;
esac
LAB_REPO="$LAB_REMOTE_DIR/repo"
LAB_RUN_DIR="$LAB_REMOTE_DIR/runs/$LAB_RUN_ID"
lab_say() { printf '[lab] %s\n' "$*" >&2; }
EOF
}

lab_check_script() {
  lab_remote_prelude
  printf 'LAB_MIN_MEM_GIB=%q\nLAB_MIN_DISK_GIB=%q\nLAB_BASE_PREFIX=%q\n' "$LAB_MIN_MEM_GIB" "$LAB_MIN_DISK_GIB" "$DOCKER_BASE_PREFIX"
  cat <<'EOF'
chk() { printf 'KOVO_LAB_CHECK\t%s\t%s\t%s\n' "$1" "$2" "$3"; }
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then chk kvm ok "/dev/kvm read/write"
else chk kvm fail "/dev/kvm missing or not read/write (enable VT-x/AMD-V; add the user to the kvm group)"; fi
for t in qemu-system-x86_64 qemu-img xorriso ssh ssh-keygen curl git node jq; do
  if command -v "$t" >/dev/null 2>&1; then chk "$t" ok "on PATH"; else chk "$t" fail "not on PATH"; fi
done
if docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then chk docker ok "daemon reachable without sudo"
else chk docker fail "daemon unreachable without sudo (install Docker; add the user to the docker group)"; fi
if command -v node >/dev/null 2>&1; then
  v="$(node -p 'process.versions.node' 2>/dev/null || echo 0)"
  if node -e 'const [a,b,c]=process.versions.node.split(".").map(Number);process.exit(a>24||(a===24&&(b>13||(b===13&&c>=1)))?0:1)' 2>/dev/null
  then chk node-version ok "$v"; else chk node-version warn "$v (kovo-bench needs >= 24.13.1)"; fi
fi
mem_kb="$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo 2>/dev/null || echo 0)"
mem_gib=$(( ${mem_kb:-0} / 1048576 ))
if (( mem_gib >= LAB_MIN_MEM_GIB )); then chk ram ok "MemAvailable ${mem_gib} GiB"
else chk ram fail "MemAvailable ${mem_gib} GiB < ${LAB_MIN_MEM_GIB} GiB (default dogfood VM uses 12 GiB)"; fi
chk cpus ok "$(nproc 2>/dev/null || echo '?') online"
anchor="$HOME/.cache"; while [[ ! -d "$anchor" ]]; do anchor="$(dirname -- "$anchor")"; done
read -r dev free_kb < <(df -Pk -- "$anchor" | awk 'NR == 2 { print $1, $4 }')
disk_gib=$(( ${free_kb:-0} / 1048576 ))
if (( disk_gib >= LAB_MIN_DISK_GIB )); then chk disk ok "${disk_gib} GiB free under ~/.cache ($dev)"
else chk disk fail "${disk_gib} GiB free under ~/.cache ($dev) < ${LAB_MIN_DISK_GIB} GiB"; fi
cache="${KOVO_RELEASE_VM_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kovo-release-vm}"
shopt -s nullglob
bases=("$cache/$LAB_BASE_PREFIX"-*.qcow2)
shopt -u nullglob
if (( ${#bases[@]} == 0 )); then chk golden-base warn "absent: the first run bakes it (or copy it per docs/remote-lab-box.md)"
else
  bad=0; for b in "${bases[@]}"; do [[ "$(stat -c '%a' -- "$b")" == 444 ]] || bad=1; done
  if (( bad == 0 )); then chk golden-base ok "${#bases[@]} cached read-only (0444) image(s)"
  else chk golden-base warn "cached image(s) not 0444 (chmod 0444 or re-bake with --rebuild-base)"; fi
fi
if got="$(git -C "$LAB_REPO" rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null)"; then
  if [[ "$got" == "$LAB_SHA" ]]; then chk repo ok "in sync at ${got:0:12}"; else chk repo warn "at ${got:0:12}, local HEAD ${LAB_SHA:0:12} (run --sync-repo)"; fi
  if [[ -f "$LAB_REPO/scripts/oss-dogfood-vm.sh" ]]; then
    if bash "$LAB_REPO/scripts/oss-dogfood-vm.sh" --check-prereqs >/dev/null 2>&1; then chk oss-prereqs ok "oss-dogfood-vm.sh --check-prereqs"
    else chk oss-prereqs fail "oss-dogfood-vm.sh --check-prereqs failed (run it on the lab box for install hints)"; fi
  fi
else chk repo warn "no checkout at <remote-dir>/repo yet (run --sync-repo)"; fi
if docker image inspect kovo-worker:local >/dev/null 2>&1; then chk worker-image ok "kovo-worker:local present"
else chk worker-image warn "kovo-worker:local absent (agentic --run-bench: npm run worker:build on the lab box)"; fi
printf 'KOVO_LAB_CHECK_DONE\n'
EOF
}

lab_sync_apply_script() {
  lab_remote_prelude
  printf 'LAB_BUNDLE=%q\n' "$1"
  cat <<'EOF'
mkdir -p -- "$LAB_REMOTE_DIR" && chmod 700 -- "$LAB_REMOTE_DIR"
[[ -d "$LAB_REPO/.git" ]] || git init -q -- "$LAB_REPO"
if [[ "$LAB_BUNDLE" == 1 ]]; then
  LAB_BUNDLE_FILE="$(mktemp "$LAB_REMOTE_DIR/.sync.XXXXXXXX")"
  trap 'rm -f -- "$LAB_BUNDLE_FILE"' EXIT
  cat > "$LAB_BUNDLE_FILE"
  git -C "$LAB_REPO" bundle verify -q "$LAB_BUNDLE_FILE" >/dev/null 2>&1 || { lab_say "git bundle failed verification"; exit 1; }
  git -C "$LAB_REPO" fetch -q --no-tags "$LAB_BUNDLE_FILE" HEAD
fi
git -C "$LAB_REPO" update-ref refs/kovo-lab/synced "$LAB_SHA"
git -C "$LAB_REPO" -c advice.detachedHead=false checkout -q --force --detach "$LAB_SHA"
git -C "$LAB_REPO" clean -q -ffdx -e node_modules
got="$(git -C "$LAB_REPO" rev-parse HEAD)"
[[ "$got" == "$LAB_SHA" ]] || { lab_say "checkout mismatch"; exit 1; }
printf 'KOVO_LAB_SYNCED\t%s\n' "$got"
EOF
}

lab_probe_script() {
  lab_remote_prelude
  printf '%s\n' 'git -C "$LAB_REPO" rev-parse --verify -q "HEAD^{commit}" 2>/dev/null || true'
}

# Remote preamble for run modes: 0700 run dir, key from SSH stdin into a 0600 file in a mktemp 0700 dir removed by
# trap on EXIT (never argv/env/log), stdin closed afterwards, and the checkout pinned to the synced SHA.
lab_run_preamble() {
  lab_remote_prelude
  printf 'LAB_NEEDS_KEY=%q\nLAB_NO_SYNC=%q\nLAB_KEY_MAX_BYTES=%q\n' "$LAB_NEEDS_KEY" "$LAB_NO_SYNC" "$LAB_KEY_MAX_BYTES"
  printf 'LAB_PROFILE_MODE=%q\nLAB_BUNDLE_MAX_BYTES=%q\n' "$LAB_PROFILE_MODE" "$LAB_BUNDLE_MAX_BYTES"
  printf 'LAB_FWD=('
  [[ ${#LAB_FWD[@]} -eq 0 ]] || printf ' %q' "${LAB_FWD[@]}"
  printf ' )\n'
  cat <<'EOF'
[[ -d "$LAB_REPO/.git" ]] || { lab_say "no checkout at <remote-dir>/repo (run --sync-repo first)"; exit 3; }
if [[ "$LAB_NO_SYNC" != 1 && "$(git -C "$LAB_REPO" rev-parse HEAD)" != "$LAB_SHA" ]]; then lab_say "checkout is not at the synced SHA"; exit 1; fi
mkdir -p -- "$LAB_RUN_DIR" && chmod 700 -- "$LAB_REMOTE_DIR/runs" "$LAB_RUN_DIR"
LAB_KEY_DIR="$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/kovo-lab-key.XXXXXXXX")"
trap 'rm -rf -- "$LAB_KEY_DIR"' EXIT
trap 'exit 130' INT TERM HUP
REMOTE_KEY_FILE=""
REMOTE_PROFILES_BUNDLE=""
if [[ "$LAB_NEEDS_KEY" == 1 && "$LAB_PROFILE_MODE" == multi-profile ]]; then
  # Multi-profile failover chain: the JSON bundle (secrets inside) lands only in this 0600 file (trap-removed dir).
  REMOTE_PROFILES_BUNDLE="$LAB_KEY_DIR/profiles.bundle.json"
  ( umask 077 && head -c "$LAB_BUNDLE_MAX_BYTES" > "$REMOTE_PROFILES_BUNDLE" )
  chmod 600 -- "$REMOTE_PROFILES_BUNDLE"
  [[ -s "$REMOTE_PROFILES_BUNDLE" ]] || { lab_say "empty model-profile bundle on stdin"; exit 3; }
elif [[ "$LAB_NEEDS_KEY" == 1 ]]; then
  REMOTE_KEY_FILE="$LAB_KEY_DIR/openrouter.key"
  ( umask 077 && head -c "$LAB_KEY_MAX_BYTES" > "$REMOTE_KEY_FILE" )
  chmod 600 -- "$REMOTE_KEY_FILE"
  [[ -s "$REMOTE_KEY_FILE" ]] || { lab_say "empty OpenRouter key on stdin"; exit 3; }
fi
exec </dev/null
cd -- "$LAB_REPO"
lab_say "run dir: $LAB_RUN_DIR"
EOF
}

lab_run_oss_script() {
  lab_run_preamble
  cat <<'EOF'
LAB_VM_TMP="$HOME/.cache/kovo/vm-tmp"
mkdir -p -- "$LAB_VM_TMP" && chmod 700 -- "$LAB_VM_TMP"
rc=0
if [[ -n "$REMOTE_PROFILES_BUNDLE" ]]; then LAB_SEED_ARGS=(--profiles-bundle "$REMOTE_PROFILES_BUNDLE"); else LAB_SEED_ARGS=(--key-file "$REMOTE_KEY_FILE"); fi
TMPDIR="$LAB_VM_TMP" bash scripts/oss-dogfood-vm.sh "${LAB_FWD[@]}" --out-dir "$LAB_RUN_DIR" "${LAB_SEED_ARGS[@]}" || rc=$?
exit "$rc"
EOF
}

lab_run_bench_script() {
  lab_run_preamble
  printf 'LAB_CASSETTE=%q\nLAB_MODEL_NAME=%q\nLAB_MODEL_ENDPOINT=%q\nLAB_MODEL_ID=%q\nLAB_MODEL_PROTOCOL=%q\n' \
    "$LAB_CASSETTE" "$MODEL_NAME" "$MODEL_ENDPOINT" "$MODEL_ID" "$MODEL_PROTOCOL"
  if [[ "$LAB_PROFILE_MODE" == multi-profile ]]; then printf 'LAB_SEED_PROFILES_JS=%q\n' "$(oss_seed_profiles_js)"; fi
  cat <<'EOF'
want="$(sha256sum package-lock.json | cut -d' ' -f1)"
stamp="node_modules/.kovo-lab-lock.sha256"
if [[ ! -f "$stamp" || "$(cat -- "$stamp")" != "$want" ]]; then
  lab_say "installing dependencies (npm ci --ignore-scripts)"
  npm ci --ignore-scripts --no-audit --no-fund >&2
  printf '%s\n' "$want" > "$stamp"
fi
LAB_BENCH_ARGS=(run "${LAB_FWD[@]}" --out-dir "$LAB_RUN_DIR/out")
if [[ -n "$REMOTE_PROFILES_BUNDLE" ]]; then
  # Ephemeral data dir holding the whole failover chain (priority DESC): bundle via stdin only, then removed.
  LAB_DATA_DIR="$LAB_KEY_DIR/data"
  seed_out="$(SMOKE_DATA_DIR="$LAB_DATA_DIR" KOVO_SEED_APP_ROOT="$LAB_REPO" \
    node --input-type=module -e "$LAB_SEED_PROFILES_JS" < "$REMOTE_PROFILES_BUNDLE" | tail -n 1)" || true
  rm -f -- "$REMOTE_PROFILES_BUNDLE"
  if ! jq -e '.ok == true' >/dev/null 2>&1 <<<"$seed_out"; then
    lab_say "model profile seeding failed: $(jq -r '.error // ([.failed[]? | .name] | join(", ") | "no profile seeded: " + .)' <<<"$seed_out" 2>/dev/null | cut -c1-240)"
    exit 1
  fi
  lab_say "seeded $(jq -r '.seeded | length' <<<"$seed_out") model profile(s) (priority DESC): $(jq -r '[.seeded[] | "\(.name) (\(.priority))"] | join(", ")' <<<"$seed_out")"
  if [[ "$(jq -r '(.failed // []) | length' <<<"$seed_out")" != 0 ]]; then
    lab_say "model profiles NOT seeded: $(jq -r '[.failed[] | "\(.name) (\(.priority))"] | join(", ")' <<<"$seed_out")"
  fi
  LAB_BENCH_ARGS+=(--data-dir "$LAB_DATA_DIR")
  [[ -z "$LAB_CASSETTE" ]] || LAB_BENCH_ARGS+=(--record-cassettes "$LAB_RUN_DIR/$LAB_CASSETTE")
elif [[ "$LAB_NEEDS_KEY" == 1 ]]; then
  # Ephemeral data dir holding ONE OpenRouter profile; the key is read from the 0600 file via stdin, then removed.
  LAB_DATA_DIR="$LAB_KEY_DIR/data"
  seed_out="$(LAB_DATA_DIR="$LAB_DATA_DIR" LAB_REPO="$LAB_REPO" SMOKE_MODEL_NAME="$LAB_MODEL_NAME" \
    SMOKE_MODEL_ENDPOINT="$LAB_MODEL_ENDPOINT" SMOKE_MODEL_ID="$LAB_MODEL_ID" SMOKE_MODEL_PROTOCOL="$LAB_MODEL_PROTOCOL" \
    node --input-type=module -e '
import { mkdirSync, readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
const repo = process.env.LAB_REPO
const { Store } = await import(pathToFileURL(repo + "/src/server/store.ts").href)
const { saveModelProfile } = await import(pathToFileURL(repo + "/src/server/runtime/llm/model-settings.ts").href)
const key = readFileSync(0, "utf8").trim()
if (!key) { console.log(JSON.stringify({ ok: false, error: "empty key" })); process.exit(3) }
mkdirSync(process.env.LAB_DATA_DIR, { recursive: true, mode: 0o700 })
const storage = new Store(process.env.LAB_DATA_DIR, { autoRecover: false })
try {
  const saved = await saveModelProfile({ name: process.env.SMOKE_MODEL_NAME, endpoint: process.env.SMOKE_MODEL_ENDPOINT,
    model: process.env.SMOKE_MODEL_ID, protocol: process.env.SMOKE_MODEL_PROTOCOL, key, priority: 100, enabled: true }, storage)
  console.log(JSON.stringify({ ok: true, profileId: saved.id }))
} catch (err) {
  const msg = String(err instanceof Error ? err.message : err).split(key).join("[REDACTED]").replace(/sk-[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
  console.log(JSON.stringify({ ok: false, error: msg.slice(0, 200) }))
  process.exitCode = 4
} finally { storage.close() }
' < "$REMOTE_KEY_FILE" | tail -n 1)" || true
  rm -f -- "$REMOTE_KEY_FILE"
  if [[ "$seed_out" != '{"ok":true'* ]]; then lab_say "model profile seeding failed: ${seed_out:0:240}"; exit 1; fi
  LAB_BENCH_ARGS+=(--data-dir "$LAB_DATA_DIR")
  [[ -z "$LAB_CASSETTE" ]] || LAB_BENCH_ARGS+=(--record-cassettes "$LAB_RUN_DIR/$LAB_CASSETTE")
fi
rc=0
env -u KOVO_DATA_DIR node scripts/kovo-bench.ts "${LAB_BENCH_ARGS[@]}" || rc=$?
exit "$rc"
EOF
}

lab_pull_script() {
  lab_remote_prelude
  printf 'LAB_PULL_REL=%q\nLAB_PULL_MAX_BYTES=%q\n' "$1" "$LAB_PULL_MAX_BYTES"
  cat <<'EOF'
f="$LAB_RUN_DIR/$LAB_PULL_REL"
[[ -f "$f" && ! -L "$f" ]] || exit 4
head -c "$LAB_PULL_MAX_BYTES" -- "$f"
EOF
}

# ---------------------------------------------------------------------------------------------
# Local orchestration
# ---------------------------------------------------------------------------------------------

lab_ssh_display() { printf 'ssh -o BatchMode=yes -- %s' "$LAB_HOST"; }

lab_pull_list() {
  case "$LAB_MODE" in
    run-oss) printf '%s\n' scorecard.json ;;
    run-bench) printf '%s\n' out/report.json out/findings.json ;;
  esac
}

lab_plan_commands() {
  local s fwd
  s="$(lab_ssh_display)"
  fwd="${LAB_FWD[*]:-}"
  case "$LAB_MODE" in
    check)
      printf '%s\n' "$s 'probe /dev/kvm, docker, qemu-system-x86_64, qemu-img, xorriso, ssh, git, node, jq; MemAvailable >= ${LAB_MIN_MEM_GIB} GiB; df ~/.cache >= ${LAB_MIN_DISK_GIB} GiB; golden base \${KOVO_RELEASE_VM_CACHE:-~/.cache/kovo-release-vm}/$DOCKER_BASE_PREFIX-*.qcow2 (0444); $LAB_REMOTE_DIR/repo HEAD; oss-dogfood-vm.sh --check-prereqs'"
      ;;
  esac
  if [[ "$LAB_MODE" == sync-repo || ( "$LAB_MODE" == run-* && "$LAB_NO_SYNC" -eq 0 ) ]]; then
    printf '%s\n' "$s 'git -C $LAB_REMOTE_DIR/repo rev-parse HEAD'"
    printf '%s\n' "git bundle create - HEAD [^<lab HEAD when it is an ancestor>] | $s 'git fetch <bundle> HEAD && git checkout --force --detach $LAB_SHA && git clean -ffdx -e node_modules'"
  fi
  case "$LAB_MODE" in
    run-oss)
      if [[ "$LAB_PROFILE_MODE" == multi-profile ]]; then
        printf '%s\n' "$s 'REMOTE_PROFILES_BUNDLE=\$(0600 file in mktemp -d 0700; trap rm EXIT) <- ssh stdin; cd $LAB_REMOTE_DIR/repo && TMPDIR=\"\$HOME/.cache/kovo/vm-tmp\" bash scripts/oss-dogfood-vm.sh $fwd --out-dir $LAB_REMOTE_DIR/runs/$LAB_RUN_ID --profiles-bundle \"\$REMOTE_PROFILES_BUNDLE\"' < <in-memory model-profile bundle (priority DESC)>"
      else
        printf '%s\n' "$s 'REMOTE_KEY_FILE=\$(mktemp 0600 in mktemp -d 0700; trap rm EXIT) <- ssh stdin; cd $LAB_REMOTE_DIR/repo && TMPDIR=\"\$HOME/.cache/kovo/vm-tmp\" bash scripts/oss-dogfood-vm.sh $fwd --out-dir $LAB_REMOTE_DIR/runs/$LAB_RUN_ID --key-file \"\$REMOTE_KEY_FILE\"' < <local key file>"
      fi
      ;;
    run-bench)
      local key_part="" data_part="" stdin_part="< <local key file>"
      if [[ "$LAB_NEEDS_KEY" -eq 1 && "$LAB_PROFILE_MODE" == multi-profile ]]; then
        key_part="REMOTE_PROFILES_BUNDLE=\$(0600 file in mktemp -d 0700; trap rm EXIT) <- ssh stdin; seed every profile (priority DESC) into an ephemeral data dir; "
        stdin_part="< <in-memory model-profile bundle (priority DESC)>"
      elif [[ "$LAB_NEEDS_KEY" -eq 1 ]]; then
        key_part="REMOTE_KEY_FILE=\$(mktemp 0600 in mktemp -d 0700; trap rm EXIT) <- ssh stdin; seed ephemeral data dir from it; "
      fi
      if [[ "$LAB_NEEDS_KEY" -eq 1 ]]; then
        data_part=" --data-dir <ephemeral data dir>"
        [[ -z "$LAB_CASSETTE" ]] || data_part+=" --record-cassettes $LAB_REMOTE_DIR/runs/$LAB_RUN_ID/$LAB_CASSETTE"
      fi
      printf '%s\n' "$s '${key_part}cd $LAB_REMOTE_DIR/repo && npm ci --ignore-scripts (only when package-lock.json changed) && node scripts/kovo-bench.ts run $fwd --out-dir $LAB_REMOTE_DIR/runs/$LAB_RUN_ID/out$data_part'${key_part:+ $stdin_part}"
      ;;
  esac
  if [[ "$LAB_MODE" == run-* ]]; then
    local rel
    while IFS= read -r rel; do
      printf '%s\n' "$s 'cat $LAB_REMOTE_DIR/runs/$LAB_RUN_ID/$rel' > $LAB_OUT_DIR/${rel##*/} (0600)"
    done < <(lab_pull_list)
  fi
}

lab_print_plan() {
  local key_transfer="none" sync="none" pulls_json commands_json fwd_json
  [[ "$LAB_NEEDS_KEY" -eq 1 ]] && key_transfer="$LAB_KEY_TRANSFER"
  if [[ "$LAB_MODE" == sync-repo || ( "$LAB_MODE" == run-* && "$LAB_NO_SYNC" -eq 0 ) ]]; then sync="git-bundle-stdin"; fi
  pulls_json="$(lab_pull_list | jq -R . | jq -sc .)"
  commands_json="$(lab_plan_commands | jq -R . | jq -sc .)"
  local profiles_json='[]' skipped_json='[]'
  if [[ -n "$LAB_PROFILE_MANIFEST" ]]; then
    profiles_json="$(jq -c '[.profiles[] | {name, priority}]' <<<"$LAB_PROFILE_MANIFEST")"
    skipped_json="$(jq -c '[.skipped[] | {name, priority, reason}]' <<<"$LAB_PROFILE_MANIFEST")"
  fi
  if [[ ${#LAB_FWD[@]} -gt 0 ]]; then fwd_json="$(printf '%s\n' "${LAB_FWD[@]}" | jq -R . | jq -sc .)"; else fwd_json='[]'; fi
  jq -n \
    --arg host "$LAB_HOST" --arg mode "$LAB_MODE" --arg remoteDir "$LAB_REMOTE_DIR" --arg commit "$LAB_SHA" \
    --argjson dirty "$LAB_DIRTY" --arg sync "$sync" --arg keyTransfer "$key_transfer" --arg keySource "$LAB_KEY_SOURCE" \
    --arg runId "$LAB_RUN_ID" --arg outDir "$LAB_OUT_DIR" --arg profileSeedMode "$LAB_PROFILE_MODE" \
    --argjson profiles "$profiles_json" --argjson profilesSkipped "$skipped_json" \
    --argjson forwardedArgs "$fwd_json" --argjson pull "$pulls_json" --argjson commands "$commands_json" \
    '{dryRun: true, host: $host, mode: $mode, remoteDir: $remoteDir, commit: $commit, uncommittedChangesNotSynced: $dirty,
      sync: $sync, keyTransfer: $keyTransfer, keySource: (if $keySource == "" then null else $keySource end),
      profileSeedMode: $profileSeedMode, profiles: $profiles, profilesSkipped: $profilesSkipped,
      forwardedArgs: $forwardedArgs,
      remoteRunDir: (if ($mode | startswith("run-")) then ($remoteDir + "/runs/" + $runId) else null end),
      outDir: (if $outDir == "" then null else $outDir end), pull: $pull, commands: $commands}'
}

lab_check() {
  local out rc=0 line name status detail fails=0
  out="$(lab_ssh "$(lab_check_script)" </dev/null)" || rc=$?
  if [[ "$out" != *KOVO_LAB_CHECK_DONE* ]]; then
    log "cannot run the probe on $LAB_HOST over SSH (exit $rc). Check Tailscale/SSH access (see docs/remote-lab-box.md)."
    exit 3
  fi
  printf 'Remote lab check (%s):\n' "$LAB_HOST"
  printf '  %-6s %-20s %s\n' ok ssh "BatchMode reachable"
  while IFS=$'\t' read -r line name status detail; do
    [[ "$line" == KOVO_LAB_CHECK ]] || continue
    printf '  %-6s %-20s %s\n' "$status" "$name" "$detail"
    [[ "$status" == fail ]] && fails=$(( fails + 1 ))
  done <<<"$out"
  if (( fails > 0 )); then printf 'CHECK: FAIL (%s problem(s))\n' "$fails"; exit 3; fi
  printf 'CHECK: OK\n'
}

lab_sync_repo() {
  local remote_sha bundle=1 out
  local -a revs=(HEAD)
  remote_sha="$(lab_ssh "$(lab_probe_script)" </dev/null)" || die "Cannot reach $LAB_HOST over SSH."
  remote_sha="$(printf '%s' "$remote_sha" | tr -cd '0-9a-f' | cut -c1-64)"
  if [[ "$LAB_DIRTY" == true ]]; then log "WARN: uncommitted changes are NOT synced; only HEAD ${LAB_SHA:0:12} is transferred."; fi
  if [[ "$remote_sha" == "$LAB_SHA" ]]; then
    bundle=0
    log "lab box already holds ${LAB_SHA:0:12}; re-pinning the checkout"
  elif [[ -n "$remote_sha" ]] && git -C "$LAB_REPO_ROOT" cat-file -e "$remote_sha^{commit}" 2>/dev/null \
    && git -C "$LAB_REPO_ROOT" merge-base --is-ancestor "$remote_sha" HEAD 2>/dev/null; then
    revs+=("^$remote_sha")
    log "syncing ${LAB_SHA:0:12} (incremental git bundle over SSH stdin)"
  else
    log "syncing ${LAB_SHA:0:12} (full git bundle over SSH stdin)"
  fi
  if [[ "$bundle" -eq 1 ]]; then
    out="$(git -C "$LAB_REPO_ROOT" bundle create --quiet - "${revs[@]}" | lab_ssh "$(lab_sync_apply_script 1)")" \
      || die "Repo sync to $LAB_HOST failed."
  else
    out="$(lab_ssh "$(lab_sync_apply_script 0)" </dev/null)" || die "Repo re-pin on $LAB_HOST failed."
  fi
  [[ "$out" == *"KOVO_LAB_SYNCED"$'\t'"$LAB_SHA"* ]] || die "Repo sync to $LAB_HOST did not confirm ${LAB_SHA:0:12}."
  log "synced: $LAB_HOST:$LAB_REMOTE_DIR/repo @ $LAB_SHA"
}

lab_prepare_out_dir() {
  (umask 077 && mkdir -p -- "$LAB_OUT_DIR")
  chmod 700 -- "$LAB_OUT_DIR"
}

# Pulls one secret-free JSON result file into --out-dir (0600, atomic rename after a JSON object check).
lab_pull() {
  local rel="$1" dest tmp
  dest="$LAB_OUT_DIR/${rel##*/}"
  tmp="$(mktemp "$LAB_OUT_DIR/.pull.XXXXXXXX")"
  if lab_ssh "$(lab_pull_script "$rel")" </dev/null >"$tmp" && jq -e 'type == "object"' "$tmp" >/dev/null 2>&1; then
    chmod 600 -- "$tmp"
    mv -f -- "$tmp" "$dest"
    log "pulled ${rel##*/} -> $dest (0600)"
    return 0
  fi
  rm -f -- "$tmp"
  log "WARN: $rel was not retrieved from $LAB_HOST (missing or not a JSON object)."
  return 1
}

lab_run() {
  local rc=0 pulled=0 rel script
  if [[ "$LAB_NEEDS_KEY" -eq 1 && "$LAB_PROFILE_MODE" == multi-profile ]]; then
    log "model profiles: multi-profile seeding from $LAB_PROFILES_DIR, $(jq -r '.profiles | length' <<<"$LAB_PROFILE_MANIFEST") enabled (priority DESC): $(oss_profile_summary <<<"$LAB_PROFILE_MANIFEST") (values redacted; one bundle streamed over SSH stdin)"
  elif [[ "$LAB_NEEDS_KEY" -eq 1 ]]; then
    discover_key_file
    log "openrouter key: $KEY_FILE (value redacted; streamed over SSH stdin)"
  fi
  lab_prepare_out_dir
  [[ "$LAB_NO_SYNC" -eq 1 ]] || lab_sync_repo
  if [[ "$LAB_MODE" == run-oss ]]; then script="$(lab_run_oss_script)"; else script="$(lab_run_bench_script)"; fi
  log "running $LAB_MODE on $LAB_HOST (run id $LAB_RUN_ID)"
  if [[ "$LAB_NEEDS_KEY" -eq 1 && "$LAB_PROFILE_MODE" == multi-profile ]]; then
    # Secrets exist only inside this pipe: node:sqlite reader stdout -> SSH stdin (never a variable, file, or argv).
    oss_profiles_node bundle "$LAB_PROFILES_DIR" | lab_ssh "$script" || rc=$?
  elif [[ "$LAB_NEEDS_KEY" -eq 1 ]]; then
    lab_ssh "$script" < "$KEY_FILE" || rc=$?
  else
    lab_ssh "$script" </dev/null || rc=$?
  fi
  while IFS= read -r rel; do
    lab_pull "$rel" && pulled=$(( pulled + 1 ))
  done < <(lab_pull_list)
  if [[ "$rc" -ne 0 ]]; then
    printf 'REMOTE RUN: FAIL (%s exit %s; %s result file(s) in %s)\n' "$LAB_MODE" "$rc" "$pulled" "$LAB_OUT_DIR"
    exit 1
  fi
  if [[ "$pulled" -ne "$(lab_pull_list | wc -l)" ]]; then
    printf 'REMOTE RUN: INCOMPLETE (results missing; see %s)\n' "$LAB_OUT_DIR"
    exit 1
  fi
  printf 'REMOTE RUN: COMPLETE (%s; results in %s)\n' "$LAB_MODE" "$LAB_OUT_DIR"
}

lab_main() {
  lab_parse_args "$@"
  lab_validate_args
  if [[ "$LAB_DRY_RUN" -eq 1 ]]; then
    lab_print_plan
    exit 0
  fi
  command -v "${LAB_SSH_CMD[0]}" >/dev/null 2>&1 || { log "ssh client '${LAB_SSH_CMD[0]}' not found."; exit 3; }
  command -v base64 >/dev/null 2>&1 || { log "base64 (coreutils) is required locally."; exit 3; }
  case "$LAB_MODE" in
    check) lab_check ;;
    sync-repo) lab_sync_repo ;;
    run-oss|run-bench) lab_run ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  lab_main "$@"
fi
