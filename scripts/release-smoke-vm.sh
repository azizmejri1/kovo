#!/usr/bin/env bash
# release-smoke-vm.sh — clean-room KVM/QEMU release smoke test for published Kovo images.
#
# Boots an ephemeral Ubuntu 24.04 (noble) cloud VM from a cached, read-only, secret-free
# Docker-ready golden base image (docker.io + docker-compose-v2 + curl + jq pre-baked once; ~12s to
# `docker pull`), pulls the released `ghcr.io/<owner>/kovo:<version>` + `ghcr.io/<owner>/kovo-worker:<version>`
# images, and boots the EXACT README topology: the released `docker-compose.yml` +
# `docker/chromium-seccomp.json` (fetched at the release tag) -> `docker-proxy` (`EXEC: "0"`,
# internal-only bridge) + `kovo` (no docker.sock, cap_drop ALL, Chromium seccomp profile), after
# relaxing Ubuntu 24.04's AppArmor userns gate exactly as docs/DOCKER.md + CI do. It then checks
# `GET /health`, a fail-closed unauthenticated `GET /`, and the one-time bootstrap-secret ->
# session-cookie -> `GET /` flow, proves EXEC is denied through docker-proxy, runs the hardened
# worker-image handshake THROUGH docker-proxy, scans `/settings` + every client JS bundle for
# internal provider strings, drives a real `chromiumSandbox: true` "Sign in with browser" capture
# (0 leftover Chromium / zombie processes), seeds the OpenRouter DeepSeek V4.1 Flash model profile,
# runs one bounded live defensive scan against `--target`, inspects `kovo.sqlite` +
# `agent-sessions/*.sqlite` ON DISK (turnsUsed > 0 => durableTranscriptTurns > 0, phase0Completed or
# endpointsCount >= 1), checks the authenticated SSR run page `GET /runs/<runId>`, prints a structured
# scorecard with a per-invariant breakdown, and destroys the VM on every exit path.
#
# Docker-ready base image (`$CACHE_DIR/ubuntu-24.04-docker-ready-<bakeHash>.qcow2`):
#   * Keyed by a short SHA256 of (verified upstream base image SHA256 + bake cloud-init spec + bake
#     schema version), so it re-bakes automatically when either input changes (`--rebuild-base`
#     forces it; `--no-docker-cache` skips it and installs Docker from scratch on every run).
#   * Baked once in a temporary build VM that gets NO SSH key, NO API key, NO Docker images, and NO
#     /data: cloud-init installs only docker.io, docker-compose-v2, curl, jq, then scrubs authorized_keys, SSH host
#     keys, /var/lib/cloud/instances, and /etc/machine-id before a clean poweroff. The flattened
#     image is atomically renamed into the cache, chmod 444 (read-only), and SHA256-verified on use.
#   * Every smoke run writes ONLY to its own disposable CoW overlay.qcow2 in the ephemeral workdir.
#
# Security invariants:
#   * The OpenRouter API key is NEVER printed, logged, placed on argv, or written into cloud-init.
#     It is streamed over SSH stdin into a 0600 temp file inside the VM, then piped over
#     `docker exec -i` stdin into the profile seeder and shredded.
#   * `trap cleanup` kills QEMU (SIGTERM → SIGKILL) and removes the ephemeral workdir (overlay
#     disk, seed ISO, ephemeral SSH keypair, serial log) plus any in-progress bake workdir on EXIT,
#     INT, and TERM. The golden base image is never written by a smoke run (0444 backing file).
#   * Only structured counters are printed from the VM — never raw HTTP bodies, CLI logs, or keys.
#
# Usage:
#   bash scripts/release-smoke-vm.sh --version v0.0.3 [--target https://will.dyad.sh/]
#        [--budget-usd 0.50] [--duration-min 5] [--image-owner kovo-sh] [--source-repo kovo-sh/kovo]
#        [--key-file <path>]
#        [--rebuild-base | --no-docker-cache] [--dry-run] [--check-prereqs]
#
# Exit codes: 0 all smoke assertions passed (or --dry-run / --check-prereqs OK),
#             1 smoke assertion failed / runtime error, 2 invalid arguments,
#             3 missing prerequisites (--check-prereqs or a real run).

set -euo pipefail
umask 077

readonly SCRIPT_NAME="release-smoke-vm"
readonly SEMVER_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
readonly MODEL_NAME="OpenRouter DeepSeek V4.1 Flash"
readonly MODEL_ID="deepseek/deepseek-v4.1-flash-1017"
readonly MODEL_ENDPOINT="https://openrouter.ai/api/v1"
readonly MODEL_PROTOCOL="responses"
readonly UBUNTU_IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
readonly UBUNTU_IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
readonly VM_MEMORY_MB=6144
readonly VM_CPUS=4
readonly VM_DISK_SIZE="24G"
readonly VM_USER="ubuntu"
readonly DOCKER_BASE_PREFIX="ubuntu-24.04-docker-ready"
# Bump when the bake procedure changes in a way the cloud-init spec text does not capture.
readonly DOCKER_BASE_BAKE_SCHEMA="2"
readonly BAKE_DISK_SIZE="8G"
readonly BAKE_TIMEOUT_SEC=1200

VERSION=""
TARGET="https://will.dyad.sh/"
BUDGET_USD="0.50"
DURATION_MIN="5"
BUDGET_REQUESTS="500"
IMAGE_OWNER="kovo-sh"
SOURCE_REPO=""
KEY_FILE=""
DRY_RUN=0
CHECK_PREREQS_ONLY=0
USE_DOCKER_BASE=1
REBUILD_BASE=0

CACHE_DIR="${KOVO_RELEASE_VM_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kovo-release-vm}"
KOVO_HOST_DATA_DIR="${KOVO_DATA_DIR:-$HOME/guardian-data}"
LEGACY_KEY_FILE="$HOME/.config/guardian-fixtures/openrouter.key"

WORKDIR=""
BAKE_DIR=""
QEMU_PID=""
BOOT_BASE_IMG=""
DOCKER_BASE_IMG=""
VM_BOOT_STARTED=0
SSH_PORT=""
CLEANED_UP=0

log() { printf '[%s] %s\n' "$SCRIPT_NAME" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
usage_error() { log "ERROR: $*"; log "Run with --help for usage."; exit 2; }

usage() {
  cat <<'EOF'
Usage: bash scripts/release-smoke-vm.sh --version <vX.Y.Z> [options]   (or: ... [options] <vX.Y.Z>)

Clean-room KVM/QEMU smoke test for a published Kovo release (ephemeral Ubuntu 24.04 VM).

Options:
  --version <vX.Y.Z>     Release tag to smoke (required; strict semver with leading 'v')
  --target <url>         Live scan target (default: https://will.dyad.sh/)
  --budget-usd <n>       Max LLM spend for the bounded scan (default: 0.50)
  --duration-min <n>     Max scan duration in minutes, 1-60 (default: 5)
  --budget-requests <n>  Max brokered requests for the bounded scan (default: 500)
  --image-owner <owner>  GHCR namespace owner (default: kovo-sh)
  --source-repo <o/r>    GitHub repo whose docker-compose.yml + docker/chromium-seccomp.json are
                         fetched at the release tag (default: <image-owner>/kovo)
  --key-file <path>      Owner-only (0600) OpenRouter key file. Default: auto-discover the enabled
                         OpenRouter profile credential in $KOVO_DATA_DIR (~/guardian-data)/credentials/,
                         else ~/.config/guardian-fixtures/openrouter.key. The value is never printed.
  --rebuild-base         Discard and re-bake the cached read-only Docker-ready base image.
  --no-docker-cache      Skip the Docker-ready base; boot the raw Ubuntu image and apt-install
                         docker.io/docker-compose-v2/curl/jq via cloud-init on this run (slow legacy path).
  --dry-run              Validate args + prerequisites and print the redacted plan; no VM, no keys.
  --check-prereqs        Check /dev/kvm, QEMU, SSH, and a seed-ISO builder; print install hints.
  -h, --help             Show this help.
EOF
}

# ---------------------------------------------------------------------------------------------
# Argument parsing & validation
# ---------------------------------------------------------------------------------------------

need_value() {
  local flag="$1" value="${2-}"
  if [[ -z "$value" || "$value" == --* ]]; then
    usage_error "$flag requires a value."
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version) need_value "$1" "${2-}"; VERSION="$2"; shift 2 ;;
      --target) need_value "$1" "${2-}"; TARGET="$2"; shift 2 ;;
      --budget-usd) need_value "$1" "${2-}"; BUDGET_USD="$2"; shift 2 ;;
      --duration-min) need_value "$1" "${2-}"; DURATION_MIN="$2"; shift 2 ;;
      --budget-requests) need_value "$1" "${2-}"; BUDGET_REQUESTS="$2"; shift 2 ;;
      --image-owner) need_value "$1" "${2-}"; IMAGE_OWNER="$2"; shift 2 ;;
      --source-repo) need_value "$1" "${2-}"; SOURCE_REPO="$2"; shift 2 ;;
      --key-file) need_value "$1" "${2-}"; KEY_FILE="$2"; shift 2 ;;
      --rebuild-base) REBUILD_BASE=1; shift ;;
      --no-docker-cache) USE_DOCKER_BASE=0; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --check-prereqs) CHECK_PREREQS_ONLY=1; shift ;;
      -h|--help) usage; exit 0 ;;
      -*) usage_error "Unknown flag: $1" ;;
      *)
        # Bare positional release tag (e.g. `--dry-run v0.0.5-rc.2`), validated like --version.
        [[ -z "$VERSION" ]] || usage_error "Unexpected argument: $1 (version already set to $VERSION)"
        VERSION="$1"; shift ;;
    esac
  done
}

validate_args() {
  if [[ "$CHECK_PREREQS_ONLY" -eq 1 && -z "$VERSION" ]]; then
    return 0
  fi
  [[ -n "$VERSION" ]] || usage_error "--version is required (e.g. --version v0.0.3)."
  [[ "$VERSION" =~ $SEMVER_RE ]] \
    || usage_error "Invalid --version '$VERSION'. Expected strict semver with leading 'v' (e.g. v0.8.0 or v0.8.0-rc.1)."
  [[ "$TARGET" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] \
    || usage_error "Invalid --target '$TARGET'. Expected an http(s) URL without query/fragment."
  [[ "$BUDGET_USD" =~ ^[0-9]+(\.[0-9]{1,4})?$ ]] || usage_error "Invalid --budget-usd '$BUDGET_USD'."
  awk -v b="$BUDGET_USD" 'BEGIN { exit !(b > 0 && b <= 5) }' \
    || usage_error "--budget-usd must be > 0 and <= 5 for a release smoke."
  [[ "$DURATION_MIN" =~ ^[0-9]+$ ]] && (( DURATION_MIN >= 1 && DURATION_MIN <= 60 )) \
    || usage_error "--duration-min must be an integer between 1 and 60."
  [[ "$BUDGET_REQUESTS" =~ ^[0-9]+$ ]] && (( BUDGET_REQUESTS >= 1 && BUDGET_REQUESTS <= 10000 )) \
    || usage_error "--budget-requests must be an integer between 1 and 10000."
  [[ "$IMAGE_OWNER" =~ ^[a-z0-9]([a-z0-9-]{0,38})$ ]] \
    || usage_error "Invalid --image-owner '$IMAGE_OWNER' (lowercase GHCR namespace expected)."
  if [[ "$REBUILD_BASE" -eq 1 && "$USE_DOCKER_BASE" -eq 0 ]]; then
    usage_error "--rebuild-base and --no-docker-cache are mutually exclusive."
  fi
  if [[ -n "$KEY_FILE" && "$KEY_FILE" == *$'\n'* ]]; then
    usage_error "Invalid --key-file path."
  fi
  [[ -n "$SOURCE_REPO" ]] || SOURCE_REPO="${IMAGE_OWNER}/kovo"
  [[ "$SOURCE_REPO" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$ && "$SOURCE_REPO" != *..* ]] \
    || usage_error "Invalid --source-repo '$SOURCE_REPO' (expected <owner>/<repo>)."
  KOVO_IMAGE="ghcr.io/${IMAGE_OWNER}/kovo:${VERSION}"
  WORKER_IMAGE="ghcr.io/${IMAGE_OWNER}/kovo-worker:${VERSION}"
  # README "Option A" compose topology, pinned to the release tag (never `main`).
  COMPOSE_BASE_URL="https://raw.githubusercontent.com/${SOURCE_REPO}/${VERSION}"
}

# ---------------------------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------------------------

ISO_BUILDER=""
MISSING_PKGS=()
PREREQ_PROBLEMS=()

detect_iso_builder() {
  local tool
  for tool in cloud-localds xorriso genisoimage mkisofs; do
    if command -v "$tool" >/dev/null 2>&1; then
      ISO_BUILDER="$tool"
      return 0
    fi
  done
  ISO_BUILDER=""
  return 1
}

add_missing_pkg() {
  local pkg="$1" existing
  for existing in "${MISSING_PKGS[@]:-}"; do
    [[ "$existing" == "$pkg" ]] && return 0
  done
  MISSING_PKGS+=("$pkg")
}

# Prints a status line per prerequisite; returns 0 when every prerequisite is satisfied.
check_prereqs() {
  MISSING_PKGS=()
  PREREQ_PROBLEMS=()
  local ok=1

  if [[ -e /dev/kvm ]]; then
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
      printf '  [ok]      /dev/kvm (read/write)\n'
    else
      printf '  [MISSING] /dev/kvm exists but is not read/write for %s\n' "$(id -un)"
      PREREQ_PROBLEMS+=("Add your user to the kvm group: sudo usermod -aG kvm \"\$USER\" (then re-login)")
      ok=0
    fi
  else
    printf '  [MISSING] /dev/kvm (hardware virtualization unavailable)\n'
    PREREQ_PROBLEMS+=("Enable VT-x/AMD-V in firmware, then: sudo modprobe kvm_intel || sudo modprobe kvm_amd")
    ok=0
  fi

  local tool pkg
  for tool in qemu-system-x86_64 qemu-img ssh ssh-keygen curl sha256sum; do
    if command -v "$tool" >/dev/null 2>&1; then
      printf '  [ok]      %s\n' "$tool"
    else
      printf '  [MISSING] %s\n' "$tool"
      case "$tool" in
        qemu-system-x86_64) pkg="qemu-base" ;;
        qemu-img) pkg="qemu-img" ;;
        ssh|ssh-keygen) pkg="openssh" ;;
        curl) pkg="curl" ;;
        sha256sum) pkg="coreutils" ;;
      esac
      add_missing_pkg "$pkg"
      ok=0
    fi
  done

  if detect_iso_builder; then
    printf '  [ok]      seed ISO builder: %s\n' "$ISO_BUILDER"
  else
    printf '  [MISSING] seed ISO builder (one of: cloud-localds, xorriso, genisoimage, mkisofs)\n'
    add_missing_pkg "libisoburn"
    ok=0
  fi

  if [[ "$ok" -eq 1 ]]; then
    printf '  prerequisites: OK\n'
    return 0
  fi
  printf '  prerequisites: MISSING\n'
  if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    printf '  install (Arch/Omarchy): sudo pacman -S --needed %s\n' "${MISSING_PKGS[*]}"
  fi
  local p
  for p in "${PREREQ_PROBLEMS[@]:-}"; do
    [[ -n "$p" ]] && printf '  fix: %s\n' "$p"
  done
  return 1
}

# ---------------------------------------------------------------------------------------------
# OpenRouter key discovery (path only — the value is never read into a shell variable or printed)
# ---------------------------------------------------------------------------------------------

assert_key_file_safe() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || die "OpenRouter key file is missing or not a regular file: $path"
  [[ -s "$path" ]] || die "OpenRouter key file is empty: $path"
  local mode
  mode="$(stat -c '%a' -- "$path")"
  [[ "$mode" == "600" || "$mode" == "400" ]] \
    || die "OpenRouter key file must be owner-only (0600/0400), found $mode: $path"
}

discover_key_file() {
  if [[ -n "$KEY_FILE" ]]; then
    assert_key_file_safe "$KEY_FILE"
    return 0
  fi
  local db="$KOVO_HOST_DATA_DIR/kovo.sqlite" cred_id=""
  if [[ -f "$db" ]] && command -v sqlite3 >/dev/null 2>&1; then
    cred_id="$(sqlite3 -readonly "$db" \
      "SELECT credential_id FROM model_profiles WHERE endpoint LIKE 'https://openrouter.ai/%' AND enabled = 1 ORDER BY (model = '${MODEL_ID}') DESC, priority DESC LIMIT 1;" \
      2>/dev/null || true)"
  fi
  if [[ -n "$cred_id" && "$cred_id" =~ ^[A-Za-z0-9._-]+$ && -f "$KOVO_HOST_DATA_DIR/credentials/$cred_id" ]]; then
    KEY_FILE="$KOVO_HOST_DATA_DIR/credentials/$cred_id"
  elif [[ -f "$LEGACY_KEY_FILE" ]]; then
    KEY_FILE="$LEGACY_KEY_FILE"
  else
    die "No OpenRouter key found. Pass --key-file <0600 file>, or configure the '$MODEL_NAME' profile in $KOVO_HOST_DATA_DIR."
  fi
  assert_key_file_safe "$KEY_FILE"
}

# ---------------------------------------------------------------------------------------------
# Plan (redacted)
# ---------------------------------------------------------------------------------------------

print_plan() {
  local key_desc base_desc boot_desc seed_desc
  if [[ -n "$KEY_FILE" ]]; then
    key_desc="$KEY_FILE (value redacted; never read in dry-run)"
  else
    key_desc="auto-discover at run time: enabled OpenRouter profile credential in $KOVO_HOST_DATA_DIR/credentials/, else $LEGACY_KEY_FILE (value redacted)"
  fi
  if [[ "$USE_DOCKER_BASE" -eq 1 ]]; then
    # Read-only peek at the cache sidecar (no download, no mkdir) to show the resolved bake hash.
    local hash=""
    hash="$(docker_base_bake_hash "$(base_image_sha256)" 2>/dev/null || true)"
    if [[ -n "$hash" ]]; then
      base_desc="$(docker_base_path "$hash")"
      if [[ -f "$base_desc" ]]; then base_desc+=" (cached; SHA256 + 0444 re-verified at run time)"; else base_desc+=" (one-time bake on next run)"; fi
    else
      base_desc="$CACHE_DIR/$DOCKER_BASE_PREFIX-<bakeHash>.qcow2 (bakeHash resolved after the upstream image is verified)"
    fi
    [[ "$REBUILD_BASE" -eq 1 ]] && base_desc+=" [--rebuild-base: re-bake]"
    boot_desc="read-only Docker-ready golden base"
    seed_desc="tiny secret-free cloud-init seed ISO: ephemeral SSH public key ONLY (no apt-get; Docker already enabled)"
  else
    base_desc="disabled (--no-docker-cache): Docker installed from scratch via cloud-init on this run"
    boot_desc="cached raw Ubuntu base"
    seed_desc="secret-free cloud-init seed ISO (docker.io, docker-compose-v2, curl, jq; ZERO API keys)"
  fi
  cat <<EOF
Release smoke plan (redacted):
  version:          $VERSION
  server image:     $KOVO_IMAGE
  worker image:     $WORKER_IMAGE
  compose source:   $COMPOSE_BASE_URL/{docker-compose.yml,docker/chromium-seccomp.json} (README topology at the release tag)
  target:           $TARGET
  budget:           \$$BUDGET_USD USD, $BUDGET_REQUESTS requests, ${DURATION_MIN} min
  model:            $MODEL_NAME ($MODEL_ID, $MODEL_PROTOCOL @ $MODEL_ENDPOINT)
  openrouter key:   $key_desc
  base image cache: $CACHE_DIR/$UBUNTU_IMAGE_NAME
  docker-ready base: $base_desc
Steps:
  1. Download + SHA256-verify $UBUNTU_IMAGE_NAME once ($UBUNTU_IMAGE_BASE_URL) into the cache.
  2. Docker-ready base (unless --no-docker-cache): verify the cached 0444 golden image's SHA256, else bake it once
     in a keyless build VM (docker.io, docker-compose-v2, curl, jq only; scrub authorized_keys, SSH host keys,
     /var/lib/cloud/instances, /etc/machine-id; clean poweroff; flatten; chmod 444; atomic mv). ZERO API keys,
     Docker images, /data, SSH keys.
  3. mktemp workdir under $(vm_tmp_root) (honours \$TMPDIR); qemu-img create -f qcow2 -F qcow2 -b <$boot_desc> overlay.qcow2 $VM_DISK_SIZE (disposable CoW).
  4. Generate ephemeral Ed25519 SSH keypair + $seed_desc.
  5. Boot qemu-system-x86_64 -enable-kvm -m $VM_MEMORY_MB -smp $VM_CPUS with hostfwd 127.0.0.1:<free port> -> :22.
  6. trap cleanup EXIT/INT/TERM: SIGTERM -> SIGKILL QEMU, rm -rf workdir (overlay, seed ISO, SSH key) + any bake workdir.
  7. Wait for SSH, cloud-init completion, and Docker readiness inside the VM.
  8. Stream the OpenRouter key over SSH stdin into a 0600 temp file in the VM (never argv, never logged).
  9. Ubuntu 24.04 userns: sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 (as docs/DOCKER.md + CI); require
     Docker Engine >= 26 + docker compose.
 10. Fetch docker-compose.yml + docker/chromium-seccomp.json at $VERSION; override ONLY services.kovo.image=$KOVO_IMAGE
     and KOVO_WORKER_IMAGE=$WORKER_IMAGE; docker pull both images + docker-proxy; docker compose up -d --no-build.
 11. composeTopologyOk: kovo has no docker.sock, DOCKER_HOST=tcp://docker-proxy:2375, cap_drop ALL, no-new-privileges,
     Chromium seccomp profile, init; docker-proxy has EXEC=0 and a read-only socket. dockerProxyExecBlocked: a live
     docker exec from kovo through docker-proxy must be denied (403).
 12. Assert GET /health == 200, unauthenticated GET / == 401, and bootstrap-session GET / == 200.
 13. workerImageHandshakeOk: hardened ~2s $WORKER_IMAGE sibling (UID 10001, --network none, --read-only,
     cap-drop ALL) started by the kovo container THROUGH docker-proxy (EXEC: "0") must print the sentinel.
 14. zeroInternalProviderStrings: authenticated GET /settings (200) + every referenced client JS bundle contain none of
     the internal benchmark provider names/endpoints (labels only are reported; bodies never printed).
 15. browserSandboxOk: real "Sign in with browser" (startInteractiveLoginCapture) inside the kovo container against a
     hermetic login fixture: chrome-headless-shell with chromiumSandbox: true (no --no-sandbox, nested PID namespaces),
     HttpOnly cookie captured, then 0 leftover Chromium and 0 zombie processes.
 16. Seed '$MODEL_NAME' via docker exec -i stdin (live connection check), shred the VM key file.
 17. kovo scan --origin $TARGET --budget-usd $BUDGET_USD --budget-requests $BUDGET_REQUESTS --timeout-sec $((DURATION_MIN * 60)) --fail-on critical.
 18. On-disk transcript audit of the scan data dir: turnsUsed = SUM(assignments.turns_used) from kovo.sqlite; for each
     assignment with turns_used > 0, agent-sessions/<session_id>.sqlite must exist and its entries rows are counted
     (durableTranscriptTurns); phase0Completed = runs.phase0_completed_at != null; endpointsCount from endpoints.
 19. Authenticated run-view check: boot a short-lived run-view server (docker compose run kovo) on the scan's data dir,
     bootstrap into the cookie jar, and require GET /runs/<runId> == 200 (runUiHttp).
 20. Emit the structured scorecard + per-invariant breakdown and require ALL hard invariants:
       health/auth OK, status=complete, runUiHttp=200, costUsd <= budget, zero crashes,
       composeTopologyOk=true, dockerProxyExecBlocked=true,
       (workerCount >= 1 or workerContainersStarted >= 1) and workerImageHandshakeOk=true,
       zeroInternalProviderStrings=true, browserSandboxOk=true,
       turnsUsed == 0 or durableTranscriptTurns > 0   (HARD: turns ran => durable transcripts on disk),
       phase0Completed=true or endpointsCount >= 1.
     Destroy the VM.
EOF
}

# ---------------------------------------------------------------------------------------------
# Cleanup (guaranteed on every exit path)
# ---------------------------------------------------------------------------------------------

cleanup() {
  local rc=$?
  if [[ $# -gt 0 ]]; then rc="$1"; fi
  if [[ "$CLEANED_UP" -eq 1 ]]; then
    exit "$rc"
  fi
  CLEANED_UP=1
  trap - EXIT INT TERM
  set +e
  if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
    log "teardown: stopping QEMU (pid $QEMU_PID) with SIGTERM"
    kill -TERM "$QEMU_PID" 2>/dev/null
    local i
    for i in $(seq 1 20); do
      kill -0 "$QEMU_PID" 2>/dev/null || break
      sleep 0.5
    done
    if kill -0 "$QEMU_PID" 2>/dev/null; then
      log "teardown: QEMU still alive, sending SIGKILL"
      kill -KILL "$QEMU_PID" 2>/dev/null
    fi
    wait "$QEMU_PID" 2>/dev/null
  fi
  if [[ -n "$WORKDIR" && -d "$WORKDIR" ]]; then
    rm -rf -- "$WORKDIR"
  fi
  if [[ -n "$BAKE_DIR" && -d "$BAKE_DIR" ]]; then
    # Interrupted bake: drop the partial build disk/.part image; the golden image is never half-written.
    rm -rf -- "$BAKE_DIR"
    log "teardown: bake workdir $([[ -e "$BAKE_DIR" ]] && echo 'STILL PRESENT' || echo removed) (partial Docker-ready base discarded)"
  fi
  if [[ -n "$WORKDIR" ]]; then
    local vm_state="destroyed" dir_state="removed"
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then vm_state="STILL RUNNING"; fi
    if [[ -e "$WORKDIR" ]]; then dir_state="STILL PRESENT"; fi
    log "teardown: vm=$vm_state workdir=$dir_state (overlay disk, seed ISO, ephemeral SSH key, VM-side key file)"
  fi
  exit "$rc"
}

install_traps() {
  trap 'cleanup' EXIT
  trap 'cleanup 130' INT
  trap 'cleanup 143' TERM
}

# ---------------------------------------------------------------------------------------------
# VM lifecycle
# ---------------------------------------------------------------------------------------------

ensure_base_image() {
  mkdir -p -- "$CACHE_DIR"
  local image="$CACHE_DIR/$UBUNTU_IMAGE_NAME" sidecar="$CACHE_DIR/$UBUNTU_IMAGE_NAME.sha256"
  if [[ -f "$image" && -f "$sidecar" ]]; then
    if (cd "$CACHE_DIR" && sha256sum --quiet --check "$UBUNTU_IMAGE_NAME.sha256" >/dev/null 2>&1); then
      log "base image: cached + verified ($image)"
      return 0
    fi
    log "base image: cached copy failed verification, re-downloading"
    rm -f -- "$image" "$sidecar"
  fi
  local sums="$CACHE_DIR/SHA256SUMS.part" part="$CACHE_DIR/$UBUNTU_IMAGE_NAME.part" expected
  log "base image: downloading $UBUNTU_IMAGE_BASE_URL/$UBUNTU_IMAGE_NAME (one-time)"
  curl -fsSL --retry 3 --proto '=https' -o "$sums" "$UBUNTU_IMAGE_BASE_URL/SHA256SUMS"
  expected="$(awk -v n="$UBUNTU_IMAGE_NAME" '$2 == n || $2 == "*"n { print $1 }' "$sums" | head -n 1)"
  rm -f -- "$sums"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "Could not find a SHA256 for $UBUNTU_IMAGE_NAME in upstream SHA256SUMS."
  curl -fL --retry 3 --proto '=https' --progress-bar -o "$part" "$UBUNTU_IMAGE_BASE_URL/$UBUNTU_IMAGE_NAME"
  local actual
  actual="$(sha256sum -- "$part" | awk '{ print $1 }')"
  if [[ "$actual" != "$expected" ]]; then
    rm -f -- "$part"
    die "Base image SHA256 mismatch (expected $expected, got $actual)."
  fi
  mv -f -- "$part" "$image"
  printf '%s  %s\n' "$expected" "$UBUNTU_IMAGE_NAME" > "$sidecar"
  log "base image: downloaded + verified"
}

# ---------------------------------------------------------------------------------------------
# Docker-ready golden base image (baked once, read-only, secret-free)
# ---------------------------------------------------------------------------------------------

# SHA256 of the verified upstream base image, from the sidecar written by ensure_base_image.
base_image_sha256() {
  local sidecar="$CACHE_DIR/$UBUNTU_IMAGE_NAME.sha256"
  [[ -f "$sidecar" ]] || return 0
  awk 'NR == 1 { print $1 }' "$sidecar"
}

# Bake cloud-init spec. Deterministic (hashed into the cache key) and secret-free by construction:
# no users/SSH keys, no API keys, no Docker images, no /data. The build VM is never reachable over
# SSH; it installs docker.io/docker-compose-v2/curl/jq, scrubs per-instance state, reports a result marker on the
# serial console, and powers itself off.
bake_user_data() {
  cat <<'EOF'
#cloud-config
hostname: kovo-release-bake
ssh_pwauth: false
disable_root: true
package_update: true
packages:
  - docker.io
  - docker-compose-v2
  - curl
  - jq
write_files:
  - path: /usr/local/sbin/kovo-bake-finalize
    owner: root:root
    permissions: '0700'
    content: |
      #!/bin/bash
      # Verify the Docker toolchain, then scrub everything instance-specific before poweroff.
      set -u
      result=ok
      for tool in docker curl jq; do command -v "$tool" >/dev/null 2>&1 || result=failed; done
      docker compose version >/dev/null 2>&1 || result=failed
      systemctl enable docker.service >/dev/null 2>&1 || result=failed
      systemctl start docker.service >/dev/null 2>&1 || result=failed
      docker info >/dev/null 2>&1 || result=failed
      # Clean room: the golden image must not carry any container, image, or volume.
      [ -z "$(docker ps -aq 2>/dev/null)" ] || result=failed
      [ -z "$(docker images -aq 2>/dev/null)" ] || result=failed
      [ -z "$(docker volume ls -q 2>/dev/null)" ] || result=failed
      # Keep smoke boots quiet and deterministic: no background apt runs competing with image pulls.
      systemctl disable apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
      systemctl stop docker.service docker.socket containerd.service >/dev/null 2>&1 || true
      apt-get clean
      rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /data
      rm -f /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /etc/ssh/ssh_host_*
      cloud-init clean --logs --seed --machine-id >/dev/null 2>&1 || cloud-init clean --logs --seed >/dev/null 2>&1 || true
      rm -rf /var/lib/cloud/instances /var/lib/cloud/instance /var/lib/cloud/data
      truncate -s 0 /etc/machine-id
      rm -f /var/lib/dbus/machine-id
      for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /etc/ssh/ssh_host_*; do [ -e "$f" ] && result=failed; done
      [ -d /var/lib/cloud/instances ] && result=failed
      [ -s /etc/machine-id ] && result=failed
      journalctl --rotate >/dev/null 2>&1 || true
      journalctl --vacuum-time=1s >/dev/null 2>&1 || true
      rm -f /usr/local/sbin/kovo-bake-finalize
      fstrim -a >/dev/null 2>&1 || true
      sync
      printf 'kovo-bake-result: %s\n' "$result" > /dev/ttyS0
      # Clean poweroff while still inside runcmd, so cloud-init never re-records instance state
      # after the scrub above (systemd stops cloud-final before it can write boot-finished).
      systemctl poweroff
      sleep 600
runcmd:
  - [/usr/local/sbin/kovo-bake-finalize]
EOF
}

# Short cache key over (upstream base SHA256 + bake spec + bake schema version).
docker_base_bake_hash() {
  local base_sha="${1-}"
  [[ "$base_sha" =~ ^[0-9a-f]{64}$ ]] || return 1
  {
    printf 'kovo-docker-ready-bake schema=%s\nbase-sha256=%s\n' "$DOCKER_BASE_BAKE_SCHEMA" "$base_sha"
    bake_user_data
  } | sha256sum | cut -c1-16
}

docker_base_path() {
  printf '%s/%s-%s.qcow2\n' "$CACHE_DIR" "$DOCKER_BASE_PREFIX" "$1"
}

# A cached golden image is usable only if it is a regular, read-only (0444) file whose SHA256
# matches the sidecar recorded at bake time.
docker_base_valid() {
  local image="$1"
  [[ -f "$image" && ! -L "$image" && -f "$image.sha256" ]] || return 1
  [[ "$(stat -c '%a' -- "$image")" == "444" ]] || return 1
  (cd "$CACHE_DIR" && sha256sum --quiet --check -- "$(basename -- "$image").sha256" >/dev/null 2>&1)
}

make_seed_iso() {
  local seed_dir="$1" iso="$2"
  case "$ISO_BUILDER" in
    cloud-localds) cloud-localds "$iso" "$seed_dir/user-data" "$seed_dir/meta-data" ;;
    xorriso) xorriso -as mkisofs -quiet -output "$iso" -volid cidata -joliet -rock "$seed_dir/user-data" "$seed_dir/meta-data" ;;
    genisoimage|mkisofs) "$ISO_BUILDER" -quiet -output "$iso" -volid cidata -joliet -rock "$seed_dir/user-data" "$seed_dir/meta-data" ;;
    *) die "No seed ISO builder available." ;;
  esac
}

ensure_docker_base_image() {
  local base_sha hash lock_fd
  base_sha="$(base_image_sha256)"
  hash="$(docker_base_bake_hash "$base_sha")" || die "Cannot derive the Docker-ready bake hash (base image sidecar missing)."
  DOCKER_BASE_IMG="$(docker_base_path "$hash")"
  # Serialize concurrent smoke runs so only one bakes and nobody boots a half-published image.
  exec {lock_fd}>"$CACHE_DIR/.docker-base.lock"
  if command -v flock >/dev/null 2>&1 && ! flock -n "$lock_fd"; then
    log "docker-ready base: another run holds the bake lock; waiting"
    flock "$lock_fd"
  fi
  if [[ "$REBUILD_BASE" -eq 1 ]]; then
    log "docker-ready base: --rebuild-base set, discarding $(basename -- "$DOCKER_BASE_IMG")"
    rm -f -- "$DOCKER_BASE_IMG" "$DOCKER_BASE_IMG.sha256"
  fi
  if docker_base_valid "$DOCKER_BASE_IMG"; then
    log "docker-ready base: cached + verified, read-only 0444 ($DOCKER_BASE_IMG)"
  else
    if [[ -e "$DOCKER_BASE_IMG" || -e "$DOCKER_BASE_IMG.sha256" ]]; then
      log "docker-ready base: cached copy failed verification (mode/SHA256), re-baking"
      rm -f -- "$DOCKER_BASE_IMG" "$DOCKER_BASE_IMG.sha256"
    fi
    bake_docker_base_image
  fi
  exec {lock_fd}>&-
}

bake_docker_base_image() {
  local final="$DOCKER_BASE_IMG" name part started=$SECONDS
  name="$(basename -- "$final")"
  # Build dir lives inside the cache dir so the final rename is an atomic same-filesystem mv.
  BAKE_DIR="$(mktemp -d "$CACHE_DIR/.bake.XXXXXXXX")"
  chmod 700 -- "$BAKE_DIR"
  log "docker-ready base: one-time bake of $name (docker.io, docker-compose-v2, curl, jq only; no SSH/API keys, no images)"
  mkdir -p -- "$BAKE_DIR/seed"
  bake_user_data > "$BAKE_DIR/seed/user-data"
  printf 'instance-id: kovo-release-bake-%s\nlocal-hostname: kovo-release-bake\n' "$(date +%s)" > "$BAKE_DIR/seed/meta-data"
  make_seed_iso "$BAKE_DIR/seed" "$BAKE_DIR/seed.iso"
  qemu-img create -q -f qcow2 -F qcow2 -b "$CACHE_DIR/$UBUNTU_IMAGE_NAME" "$BAKE_DIR/bake.qcow2" "$BAKE_DISK_SIZE"
  qemu-system-x86_64 \
    -name kovo-release-bake \
    -enable-kvm -cpu host -m "$VM_MEMORY_MB" -smp "$VM_CPUS" -no-reboot \
    -display none -monitor none -serial "file:$BAKE_DIR/serial.log" \
    -drive "file=$BAKE_DIR/bake.qcow2,if=virtio,format=qcow2,discard=unmap" \
    -drive "file=$BAKE_DIR/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    </dev/null >/dev/null 2>&1 &
  QEMU_PID=$!
  local deadline=$(( SECONDS + BAKE_TIMEOUT_SEC )) qemu_rc=0
  while kill -0 "$QEMU_PID" 2>/dev/null; do
    (( SECONDS < deadline )) || die "Docker-ready base bake timed out after ${BAKE_TIMEOUT_SEC}s."
    sleep 3
  done
  wait "$QEMU_PID" || qemu_rc=$?
  QEMU_PID=""
  [[ "$qemu_rc" -eq 0 ]] || die "Docker-ready base bake VM exited with status $qemu_rc."
  # Only the result marker is read from the serial log; nothing else from it is printed.
  grep -qa 'kovo-bake-result: ok' "$BAKE_DIR/serial.log" \
    || die "Docker-ready base bake did not report success (docker.io/docker-compose-v2/curl/jq install or clean-room scrub failed); nothing cached."
  part="$BAKE_DIR/$name.part"
  # Flatten into a standalone qcow2 (no backing chain); zero/trimmed clusters are skipped (sparse).
  qemu-img convert -q -O qcow2 "$BAKE_DIR/bake.qcow2" "$part"
  chmod 444 -- "$part"
  printf '%s  %s\n' "$(sha256sum -- "$part" | awk '{ print $1 }')" "$name" > "$BAKE_DIR/$name.sha256"
  chmod 444 -- "$BAKE_DIR/$name.sha256"
  mv -f -- "$part" "$final"
  mv -f -- "$BAKE_DIR/$name.sha256" "$final.sha256"
  rm -rf -- "$BAKE_DIR"
  BAKE_DIR=""
  # Drop golden images from older bake hashes (base image or recipe changed).
  local stale
  for stale in "$CACHE_DIR/$DOCKER_BASE_PREFIX"-*.qcow2; do
    [[ -e "$stale" && "$stale" != "$final" ]] || continue
    rm -f -- "$stale" "$stale.sha256"
    log "docker-ready base: pruned stale $(basename -- "$stale")"
  done
  log "docker-ready base: baked in $(( SECONDS - started ))s, read-only 0444 ($final)"
}

pick_free_port() {
  local port i
  for i in $(seq 1 50); do
    port=$(( 20000 + RANDOM % 40000 ))
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      printf '%s\n' "$port"
      return 0
    fi
  done
  die "Could not find a free localhost port for SSH forwarding."
}

build_seed_iso() {
  local seed_dir="$WORKDIR/seed" pubkey
  mkdir -p -- "$seed_dir"
  pubkey="$(cat -- "$WORKDIR/id_ed25519.pub")"
  # Secret-free cloud-init: only the ephemeral SSH public key (+ package installs on the legacy
  # --no-docker-cache path). ZERO API keys.
  {
    cat <<EOF
#cloud-config
hostname: kovo-release-smoke
users:
  - name: $VM_USER
    groups: [sudo]
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - $pubkey
ssh_pwauth: false
disable_root: true
EOF
    if [[ "$USE_DOCKER_BASE" -eq 1 ]]; then
      # docker.io/docker-compose-v2/curl/jq are pre-baked into the read-only Docker-ready base: no apt-get at boot.
      printf 'package_update: false\npackage_upgrade: false\n'
    else
      cat <<'EOF'
package_update: true
packages:
  - docker.io
  - docker-compose-v2
  - curl
  - jq
runcmd:
  - [systemctl, enable, --now, docker]
EOF
    fi
  } > "$seed_dir/user-data"
  printf 'instance-id: kovo-release-smoke-%s\nlocal-hostname: kovo-release-smoke\n' "$(date +%s)" > "$seed_dir/meta-data"
  make_seed_iso "$seed_dir" "$WORKDIR/seed.iso"
}

SSH_OPTS=()

vm_ssh() {
  ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" "$@"
}

# Ephemeral workdir root. Honours $TMPDIR (e.g. ~/.cache/kovo/vm-tmp) so multi-GiB qcow2 overlays
# never land in a RAM-backed /tmp tmpfs during multi-VM runs.
vm_tmp_root() {
  printf '%s' "${TMPDIR:-/tmp}"
}

# Creates the 0700 mktemp workdir under vm_tmp_root, creating the root (0700) first if it is missing.
make_vm_workdir() {
  local root
  root="$(vm_tmp_root)"
  (umask 077 && mkdir -p -- "$root")
  WORKDIR="$(mktemp -d "$root/kovo-release-vm.XXXXXXXX")"
  chmod 700 -- "$WORKDIR"
}

boot_vm() {
  make_vm_workdir
  log "workdir: $WORKDIR"
  ssh-keygen -q -t ed25519 -N '' -C "kovo-release-smoke-ephemeral" -f "$WORKDIR/id_ed25519" >/dev/null
  build_seed_iso
  # Disposable CoW overlay: the (read-only) backing image is never written by a smoke run.
  qemu-img create -q -f qcow2 -F qcow2 -b "$BOOT_BASE_IMG" "$WORKDIR/overlay.qcow2" "$VM_DISK_SIZE"
  SSH_PORT="$(pick_free_port)"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "Could not allocate a localhost SSH port."
  SSH_OPTS=(
    -i "$WORKDIR/id_ed25519" -p "$SSH_PORT"
    -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$WORKDIR/known_hosts"
    -o LogLevel=ERROR -o ServerAliveInterval=15 -o ServerAliveCountMax=8
  )
  VM_BOOT_STARTED=$SECONDS
  log "booting VM: -enable-kvm -m $VM_MEMORY_MB -smp $VM_CPUS, ssh on 127.0.0.1:$SSH_PORT"
  qemu-system-x86_64 \
    -name kovo-release-smoke \
    -enable-kvm -cpu host -m "$VM_MEMORY_MB" -smp "$VM_CPUS" \
    -display none -monitor none -serial "file:$WORKDIR/serial.log" \
    -drive "file=$WORKDIR/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=$WORKDIR/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    </dev/null >/dev/null 2>&1 &
  QEMU_PID=$!
}

wait_for_vm() {
  local deadline=$(( SECONDS + 600 ))
  log "waiting for SSH"
  until vm_ssh true 2>/dev/null; do
    kill -0 "$QEMU_PID" 2>/dev/null || die "QEMU exited before SSH became available."
    (( SECONDS < deadline )) || die "Timed out waiting for VM SSH."
    sleep 5
  done
  if [[ "$USE_DOCKER_BASE" -eq 1 ]]; then
    log "waiting for cloud-init (ephemeral SSH key only; Docker pre-baked)"
  else
    log "waiting for cloud-init (Docker install)"
  fi
  local ci_rc=0
  vm_ssh 'sudo cloud-init status --wait >/dev/null 2>&1' || ci_rc=$?
  # cloud-init exits 2 for "done with recoverable warnings"; anything else is fatal.
  [[ "$ci_rc" -eq 0 || "$ci_rc" -eq 2 ]] || die "cloud-init failed inside the VM (exit $ci_rc)."
  deadline=$(( SECONDS + 180 ))
  until vm_ssh 'sudo docker info >/dev/null 2>&1'; do
    (( SECONDS < deadline )) || die "Docker did not become ready inside the VM."
    sleep 3
  done
  log "VM ready in $(( SECONDS - VM_BOOT_STARTED ))s: $(vm_ssh 'sudo docker version --format "docker server {{.Server.Version}}"' 2>/dev/null || echo 'docker ready')"
}

transfer_key() {
  # Key bytes travel only over SSH stdin into a 0600 file; never argv, never logged.
  vm_ssh 'umask 077; mkdir -p /tmp/kovo-smoke && cat > /tmp/kovo-smoke/openrouter.key && chmod 600 /tmp/kovo-smoke/openrouter.key' < "$KEY_FILE"
  log "openrouter key: transferred over SSH stdin into a 0600 VM temp file (value not printed)"
}

# Profile seeder executed inside the kovo container. Reads the key from stdin only.
seed_profile_js() {
  cat <<'EOF'
import { mkdirSync, readFileSync } from 'node:fs'
import { Store } from '/app/src/server/store.ts'
import { listModelProfiles, saveModelProfile } from '/app/src/server/runtime/llm/model-settings.ts'
const dataDir = process.env.SMOKE_DATA_DIR
const key = readFileSync(0, 'utf8').trim()
const scrub = (s) => String(s ?? '').split(key || '\u0000').join('[REDACTED]').replace(/sk-[A-Za-z0-9_-]{8,}/g, '[REDACTED]').slice(0, 200)
if (!key) { console.log(JSON.stringify({ ok: false, error: 'empty key on stdin' })); process.exit(3) }
mkdirSync(dataDir, { recursive: true, mode: 0o700 })
const storage = new Store(dataDir, { autoRecover: false })
try {
  const saved = await saveModelProfile({
    name: process.env.SMOKE_MODEL_NAME,
    endpoint: process.env.SMOKE_MODEL_ENDPOINT,
    model: process.env.SMOKE_MODEL_ID,
    protocol: process.env.SMOKE_MODEL_PROTOCOL,
    key,
    priority: 100,
    enabled: true,
  }, storage)
  const p = listModelProfiles(storage).find(x => x.id === saved.id)
  console.log(JSON.stringify({ ok: true, profileId: saved.id, model: p?.model ?? null, protocol: p?.protocol ?? null, enabled: p?.enabled ?? null }))
} catch (err) {
  console.log(JSON.stringify({ ok: false, error: scrub(err instanceof Error ? err.message : err) }))
  process.exitCode = 4
} finally {
  storage.close()
}
EOF
}

# Structured run summary executed inside the kovo container (counters only; no bodies).
# Besides the Store counters it inspects the CLI scan's data dir ON DISK inside the VM:
#   * `<dataDir>/kovo.sqlite`: SUM(assignments.turns_used) (never below runs.turns_used),
#     runs.phase0_completed_at, and the run's discovered endpoints;
#   * `<dataDir>/agent-sessions/<session_id>.sqlite`: for every assignment with turns_used > 0, the
#     durable transcript must exist and its `entries` rows are counted (durableTranscriptTurns).
# Any inspection error fails closed: turnsUsed keeps the run's own counter while durable
# transcripts, phase0Completed, and endpointsCount stay at zero/false.
summary_js() {
  cat <<'EOF'
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Store } from '/app/src/server/store.ts'
const dataDir = process.env.SMOKE_DATA_DIR
const runId = process.env.SMOKE_RUN_ID
const SESSION_ID_RE = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}$/
const short = (err) => String(err instanceof Error ? err.message : err).replace(/[^\x20-\x7e]/g, '').slice(0, 200)
function findSessionDb(root, file, depth = 0) {
  const direct = join(root, file)
  if (existsSync(direct)) return direct
  if (depth >= 2) return null
  let dirs = []
  try { dirs = readdirSync(root, { withFileTypes: true }).filter(d => d.isDirectory()) } catch { return null }
  for (const d of dirs) {
    const hit = findSessionDb(join(root, d.name), file, depth + 1)
    if (hit) return hit
  }
  return null
}
function durableTranscripts(runTurnsUsed) {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  try {
    const run = db.prepare('SELECT phase0_completed_at AS p0, turns_used AS turns FROM runs WHERE id = ?').get(runId)
    if (!run) throw new Error('run row missing from kovo.sqlite')
    const rows = db.prepare('SELECT session_id AS sessionId, turns_used AS turns FROM assignments WHERE run_id = ?').all(runId)
    const ep = db.prepare('SELECT COUNT(*) AS n, COUNT(DISTINCT origin) AS origins FROM endpoints WHERE run_id = ?').get(runId) ?? {}
    let assignmentTurns = 0, assignmentsWithTurns = 0, entries = 0, sessions = 0, missing = 0
    for (const row of rows) {
      const turns = Number(row.turns ?? 0)
      if (!(turns > 0)) continue
      assignmentTurns += turns
      assignmentsWithTurns++
      const sid = String(row.sessionId ?? '')
      const path = SESSION_ID_RE.test(sid) ? findSessionDb(join(dataDir, 'agent-sessions'), sid + '.sqlite') : null
      let n = 0
      if (path) {
        try {
          const s = new DatabaseSync(path, { readOnly: true })
          try { n = Number(s.prepare('SELECT COUNT(*) AS n FROM entries').get()?.n ?? 0) } finally { s.close() }
        } catch { n = 0 }
      }
      if (n > 0) { entries += n; sessions++ } else missing++
    }
    return {
      turnsUsed: Math.max(assignmentTurns, Number(run.turns ?? 0), runTurnsUsed),
      assignmentsWithTurns,
      durableTranscriptTurns: entries,
      durableTranscriptSessions: sessions,
      transcriptsMissing: missing,
      phase0Completed: run.p0 != null,
      endpointsCount: Number(ep.n ?? 0),
      endpointOrigins: Number(ep.origins ?? 0),
    }
  } finally {
    db.close()
  }
}
const storage = new Store(dataDir, { autoRecover: false })
try {
  const run = storage.run(runId)
  const workers = storage.workerList(runId)
  const detail = storage.runDetail(runId)
  const findings = Array.isArray(detail?.findings) ? detail.findings : []
  const runTurnsUsed = Number(run.turnsUsed ?? 0)
  let disk
  try {
    disk = durableTranscripts(runTurnsUsed)
  } catch (err) {
    disk = { turnsUsed: runTurnsUsed, assignmentsWithTurns: 0, durableTranscriptTurns: 0, durableTranscriptSessions: 0,
      transcriptsMissing: 0, phase0Completed: false, endpointsCount: 0, endpointOrigins: 0, transcriptInspectionError: short(err) }
  }
  console.log(JSON.stringify({
    runId,
    status: run.status,
    phase: run.phase ?? null,
    probes: Number(run.spentRequests ?? 0),
    findings: findings.length,
    confirmed: findings.filter(f => f.status === 'confirmed').length,
    costUsd: Number(Number(run.spentUsd ?? 0).toFixed(4)),
    tokens: Number(run.spentTokens ?? 0),
    turns: runTurnsUsed,
    workerCount: workers.length,
    workersFailed: workers.filter(w => w.status === 'failed').length,
    ...disk,
  }))
} catch (err) {
  console.log(JSON.stringify({ error: short(err) }))
  process.exitCode = 1
} finally {
  storage.close()
}
EOF
}

# Hermetic login fixture (same pattern as scripts/docker-prod-smoke.sh browser-sandbox-e2e), run from
# the kovo image as a hardened container on the compose default network: GET /login renders a form at
# fixed coordinates, POST /login sets an HttpOnly session cookie and 303s to /dashboard, and
# /dashboard is served only to that cookie. The credential is a per-run throwaway, never printed.
login_fixture_js() {
  cat <<'EOF'
const http = require("node:http")
const crypto = require("node:crypto")
const [port, user, pass] = process.argv.slice(1)
const token = "sess-" + crypto.createHash("sha256").update(pass).digest("hex")
const state = { loginPosts: 0, logins: 0, authedDashboard: 0 }
const headers = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" }
const authed = req => (req.headers.cookie || "").split(/;\s*/).includes("kovo_smoke_session=" + token)
const field = "position:absolute;left:40px;width:300px;height:32px;box-sizing:border-box;margin:0"
const loginPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kovo Smoke Login</title></head><body style="margin:0">
<form method="post" action="/login"><input id="u" name="username" autocomplete="off" style="${field};top:40px">
<input id="p" name="password" type="password" style="${field};top:100px"><button id="s" type="submit" style="${field};top:160px">Sign in</button></form></body></html>`
const send = (res, code, body, extra = {}) => { res.writeHead(code, { ...headers, ...extra }); res.end(body) }
http.createServer((req, res) => {
  const path = new URL(req.url, "http://fixture").pathname
  if (path === "/health") return send(res, 200, "ok", { "content-type": "text/plain" })
  if (path === "/__smoke/state") return send(res, 200, JSON.stringify(state), { "content-type": "application/json" })
  if (path === "/") return send(res, 302, "", { location: authed(req) ? "/dashboard" : "/login" })
  if (path === "/login" && req.method === "GET") return send(res, 200, loginPage)
  if (path === "/login" && req.method === "POST") {
    let body = ""
    req.setEncoding("utf8")
    req.on("data", chunk => { body += chunk; if (body.length > 4096) req.destroy() })
    req.on("end", () => {
      state.loginPosts++
      const form = new URLSearchParams(body)
      if (form.get("username") !== user || form.get("password") !== pass) return send(res, 401, "<!doctype html><title>Denied</title>")
      state.logins++
      send(res, 303, "", { location: "/dashboard", "set-cookie": `kovo_smoke_session=${token}; Path=/; HttpOnly; SameSite=Lax` })
    })
    return
  }
  if (path === "/dashboard") {
    if (!authed(req)) return send(res, 302, "", { location: "/login" })
    state.authedDashboard++
    return send(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kovo Smoke Dashboard</title></head><body><h1 id="whoami">Signed in</h1></body></html>`)
  }
  send(res, 404, "not found", { "content-type": "text/plain" })
}).listen(Number(port), "0.0.0.0")
EOF
}

# Real "Sign in with browser" probe executed inside the running compose `kovo` container (UID 10001,
# KOVO_INSECURE_NO_SANDBOX unset): startInteractiveLoginCapture -> launchPlaywrightChromium must launch
# chrome-headless-shell with chromiumSandbox: true (no --no-sandbox; renderers in nested PID
# namespaces), sign in through forwarded input, capture the HttpOnly cookie, and close with zero
# Chromium processes left. Prints one `KOVO_BROWSER_SANDBOX_OK ...` counters line on success.
browser_sandbox_js() {
  cat <<'EOF'
const [origin, user, pass] = process.argv.slice(1)
const fs = await import("node:fs")
const { createHash } = await import("node:crypto")
const sleep = ms => new Promise(r => setTimeout(r, ms))
const fail = msg => { throw new Error("FAIL " + msg) }
const procs = () => fs.readdirSync("/proc").filter(d => /^[0-9]+$/.test(d)).flatMap(pid => {
  try {
    return [{ pid, status: fs.readFileSync(`/proc/${pid}/status`, "utf8"), argv: fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0") }]
  } catch { return [] }
})
const isChromium = p => /ms-playwright|headless_shell|chrom/i.test(p.argv[0] || "")
const nspidDepth = p => (/^NSpid:\s*(.*)$/m.exec(p.status)?.[1] ?? "").trim().split(/\s+/).filter(Boolean).length
if (process.env.KOVO_INSECURE_NO_SANDBOX !== undefined) fail("KOVO_INSECURE_NO_SANDBOX must be unset")
const auth = await import("/app/src/server/boundary/auth/browser-session-auth.ts")
const launchOpts = auth.buildBrowserSessionChromiumLaunchOptions()
if (launchOpts.chromiumSandbox !== true || launchOpts.args.some(a => a.startsWith("--no-sandbox"))) fail("browser-session launch options are not chromiumSandbox: true")
const path = url => new URL(url).pathname
let session, summary
try {
  session = await auth.startInteractiveLoginCapture({ projectId: "kovo-release-smoke", targetOrigin: origin, allowLocalLab: true, ttlMs: 120_000 })
  if (session.lastError()) fail("initial navigation error")
  if (path(session.currentUrl()) !== "/login") fail("expected the fixture to land on /login")
  const chromium = procs().filter(isChromium)
  if (chromium.length < 2) fail(`expected a multi-process Chromium, found ${chromium.length} process(es)`)
  if (chromium.some(p => p.argv.some(a => a === "--no-sandbox" || a.startsWith("--no-sandbox=")))) fail("a Chromium process runs with --no-sandbox")
  const sandboxed = chromium.filter(p => nspidDepth(p) >= 2).length
  if (sandboxed < 1) fail("no Chromium process runs in a nested PID namespace (namespace sandbox inactive)")
  for (let i = 0; i < 100 && !session.latestFrame(); i++) await sleep(100)
  if (!session.latestFrame()?.data) fail("no screencast frame was rendered")
  const click = async (x, y) => {
    await session.dispatchMouse({ type: "mousePressed", x, y, button: "left", clickCount: 1 })
    await session.dispatchMouse({ type: "mouseReleased", x, y, button: "left", clickCount: 1 })
  }
  await click(190, 56)
  await session.dispatchKey({ type: "insertText", text: user })
  await click(190, 116)
  await session.dispatchKey({ type: "insertText", text: pass })
  await click(190, 176)
  for (let i = 0; i < 150 && path(session.currentUrl()) !== "/dashboard"; i++) await sleep(100)
  if (path(session.currentUrl()) !== "/dashboard") fail("sign-in did not reach /dashboard")
  const bundle = await session.completeCapture()
  const cookies = bundle.storageState?.cookies ?? []
  const cookie = cookies.find(c => c.name === "kovo_smoke_session")
  if (!cookie) fail(`session cookie was not captured (${cookies.length} cookies)`)
  if (cookie.value !== "sess-" + createHash("sha256").update(pass).digest("hex")) fail("captured session cookie value mismatch")
  if (cookie.httpOnly !== true) fail("captured session cookie lost HttpOnly")
  summary = `chromium=${chromium.length} nestedPidNs=${sandboxed} cookies=${cookies.length}`
} finally {
  await session?.dispose().catch(() => undefined)
}
for (let i = 0; i < 100 && procs().some(isChromium); i++) await sleep(100)
const left = procs().filter(isChromium).length
if (left) fail(`${left} Chromium process(es) still alive after the capture closed`)
console.log("KOVO_BROWSER_SANDBOX_OK chromiumSandbox=true " + summary)
EOF
}

# Container-wide post-probe check: no Chromium survived and nothing is a zombie under tini (PID 1).
procs_check_js() {
  cat <<'EOF'
const fs = require("node:fs")
const procs = fs.readdirSync("/proc").filter(d => /^[0-9]+$/.test(d)).flatMap(pid => {
  try { return [{ status: fs.readFileSync(`/proc/${pid}/status`, "utf8"), exe: fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0")[0] }] } catch { return [] }
})
const field = (p, k) => (new RegExp("^" + k + ":\\s*(\\S+)", "m").exec(p.status) || [])[1]
const chromium = procs.filter(p => /ms-playwright|headless_shell|chrom/i.test(p.exe)).length
const zombies = procs.filter(p => field(p, "State") === "Z").length
console.log(JSON.stringify({ chromium, zombies }))
process.exit(chromium || zombies ? 1 : 0)
EOF
}

# Reduce container boot logs (stdin) to ONE compact, sanitized error line for the scorecard
# `errors.serverBootError` field (e.g. a Node `Error [ERR_MODULE_NOT_FOUND]: ...` boot crash).
# Prefers a `XxxError [ERR_CODE]: message` line, then a bare `ERR_*` code / fatal marker. URLs,
# credential-like assignments, bearer values, and long token-like runs are redacted; never emits
# more than one line or 240 printable characters. Prints nothing when no error line is found.
# Shipped verbatim into the VM driver via `declare -f`.
sanitize_boot_log() {
  local logs line
  logs="$(tr -d '\r' | tail -n 25)"
  line="$(grep -m1 -E '^[[:space:]]*([A-Z][A-Za-z]*)?Error( \[[A-Z0-9_]+\])?: ' <<<"$logs" || true)"
  if [[ -z "$line" ]]; then
    line="$(grep -m1 -oE 'ERR_[A-Z0-9_]+|FATAL ERROR.*|Segmentation fault|JavaScript heap out of memory' <<<"$logs" || true)"
  fi
  [[ -n "$line" ]] || return 0
  printf '%s\n' "$line" \
    | sed -E \
        -e 's#[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]"<>]+#<url>#g' \
        -e 's#(bearer|basic)[[:space:]]+[^[:space:]]+#\1 <redacted>#Ig' \
        -e 's#((authorization|token|secret|password|passwd|api[_-]?key|cookie)["]?[[:space:]]*[:=][[:space:]]*)[^[:space:],;]+#\1<redacted>#Ig' \
        -e 's#[A-Za-z0-9_+=-]{32,}#<redacted>#g' \
        -e 's#^[[:space:]]+##' \
    | head -n 1 | tr -cd '[:print:]' | cut -c1-240
}

# Driver executed as root inside the VM. Arguments are pre-validated on the host. It prints
# progress lines plus a final `KOVO_SMOKE_SUMMARY=<json>` line and exits 0 only when every
# smoke assertion passes.
#
# Topology is the exact README "Option A" stack: the released `docker-compose.yml` +
# `docker/chromium-seccomp.json` (fetched at the release tag) bring up `docker-proxy`
# (tecnativa socket proxy, `EXEC: "0"`, internal-only bridge) + `kovo` (no docker.sock mount,
# `DOCKER_HOST=tcp://docker-proxy:2375`, cap_drop ALL, Chromium seccomp profile, tini init). A tiny
# `compose.release-smoke.yml` override pins ONLY `services.kovo.image` and `KOVO_WORKER_IMAGE` to the
# released images under test.
vm_driver_sh() {
  printf '#!/usr/bin/env bash\n'
  declare -f sanitize_boot_log
  cat <<'EOF'
set -euo pipefail
umask 077
KOVO_IMAGE="$1"; WORKER_IMAGE="$2"; TARGET="$3"; BUDGET_USD="$4"; DURATION_MIN="$5"; BUDGET_REQUESTS="$6"; COMPOSE_BASE_URL="$7"
# JSON-safe budget number for the scorecard (host-validated decimal; e.g. "00.5" -> 0.5000).
BUDGET_JSON="$(awk -v b="$BUDGET_USD" 'BEGIN { printf "%.4f", b }')"
SMOKE_DIR=/tmp/kovo-smoke
KEY_PATH="$SMOKE_DIR/openrouter.key"
COOKIE_JAR="$SMOKE_DIR/cookies.txt"
COMPOSE_DIR=/opt/kovo-release-smoke
COMPOSE_PROJECT=kovo-release-smoke
COMPOSE=(docker compose -p "$COMPOSE_PROJECT" --project-directory "$COMPOSE_DIR"
  -f "$COMPOSE_DIR/docker-compose.yml" -f "$COMPOSE_DIR/compose.release-smoke.yml")
CONTAINER=""; PROXY_CONTAINER=""
VIEW_CONTAINER=kovo-release-smoke-run-view
VIEW_PORT=8001
LOGIN_FIXTURE=kovo-release-smoke-login
LOGIN_ALIAS=kovo-smoke-login
LOGIN_PORT=8081
LOGIN_USER=kovo-smoke
DATA_DIR=/data/release-smoke/data
OUT_DIR=/data/release-smoke
NODE_FLAGS=(--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000)
# Internal benchmark/provider identifiers that must never ship in the OSS UI (/settings + JS bundles).
FORBIDDEN_PROVIDER_STRINGS=('Morph Ultra' 'OpenCode Go' 'morph-dsv41flash' 'api.morphllm.com' 'opencode.ai/inference' 'OpenScale')
MAX_JS_BUNDLES=200
say() { printf '[vm] %s\n' "$*" >&2; }
health_code=0; ui_unauth_code=0; ui_code=0; seed_ok=false; profile_model=null; cli_exit=-1
scan='{}'; worker_starts=0; worker_bad_exits=0; server_restarts=0; server_state=unknown; fatal_markers=0
server_boot_error=""; run_id=""; run_ui_code=0; worker_handshake_ok=false
userns_restrict=absent; compose_sha=""; seccomp_sha=""; compose_topology='{}'; compose_topology_ok=false
proxy_exec_blocked=false; browser_sandbox_ok=false; browser_sandbox_detail=""
settings_code=0; js_bundles=0; provider_hits='[]'; zero_provider_strings=false
to_code() { if [[ "${1-}" =~ ^[0-9]+$ ]]; then printf '%s\n' "$((10#$1))"; else printf '0\n'; fi; }
wait_for_health() {
  local port="$1" code=0
  for _ in $(seq 1 60); do
    code="$(to_code "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${port}/health" || true)")"
    [[ "$code" -eq 200 ]] && break
    sleep 2
  done
  printf '%s\n' "$code"
}
# `GET /` is protected by a per-start one-time bootstrap secret (serve.ts writes it owner-only to
# $KOVO_DATA_DIR/bootstrap). Unauthenticated requests must fail closed with 401; then the real
# operator handshake runs: GET /?bootstrap=<secret> -> 303 + Set-Cookie (into $COOKIE_JAR) ->
# GET / -> 200. The secret is never echoed, logged, placed on argv (URL goes via `curl -K -`
# stdin), or emitted. Prints "<unauthenticated code> <bootstrap-session code>".
ui_session_check() {
  local container="$1" port="$2" secret_path="$3" unauth code=0 secret=""
  unauth="$(to_code "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:${port}/" || true)")"
  if [[ "$unauth" -eq 200 ]]; then
    code=200
  elif [[ "$unauth" -eq 401 ]]; then
    secret="$(docker exec "$container" cat "$secret_path" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$secret" =~ ^[a-f0-9]{64}$ ]]; then
      code="$(to_code "$(printf 'url = "http://127.0.0.1:%s/?bootstrap=%s"\n' "$port" "$secret" \
        | curl -K - -s -L --max-redirs 3 -c "$COOKIE_JAR" -b "$COOKIE_JAR" -o /dev/null -w '%{http_code}' --max-time 10 \
        || true)")"
    else
      say "bootstrap secret missing or malformed in $container (value redacted)"
    fi
    secret=""
  fi
  printf '%s %s\n' "$unauth" "$code"
}
# Hashed Vite JS chunk basenames referenced by an HTML page or a JS bundle (`/assets/x.js`,
# `assets/x.js`, or a sibling `./x.js` import), one per line.
asset_refs() {
  grep -oE '(/assets/|assets/|\./)[A-Za-z0-9._-]+\.js' "$1" 2>/dev/null | sed -E 's#^.*/##' | sort -u || true
}
# Appends every forbidden internal provider string found in file $1 to provider_hits (labels only).
scan_provider_strings() {
  local file="$1" s
  for s in "${FORBIDDEN_PROVIDER_STRINGS[@]}"; do
    if grep -qiF -- "$s" "$file"; then
      provider_hits="$(jq -c --arg s "$s" 'if index([$s]) then . else . + [$s] end' <<<"$provider_hits")"
    fi
  done
}
# zeroInternalProviderStrings: authenticated GET /settings must be 200 HTML, and that page plus every
# client JS bundle it (transitively) references must be free of FORBIDDEN_PROVIDER_STRINGS. Fails
# closed when /settings or its bundles cannot be fetched. Never prints bodies; only counts + labels.
provider_strings_check() {
  local dir="$SMOKE_DIR/ui-assets" asset code seen=" " queue=() more=()
  rm -rf "$dir"; mkdir -p "$dir"
  settings_code="$(to_code "$(curl -s -o "$dir/settings.html" -w '%{http_code}' -b "$COOKIE_JAR" --max-time 20 \
    "http://127.0.0.1:8000/settings" || true)")"
  if [[ "$settings_code" -ne 200 || ! -s "$dir/settings.html" ]]; then
    say "GET /settings -> $settings_code; cannot certify zeroInternalProviderStrings"
    return 0
  fi
  scan_provider_strings "$dir/settings.html"
  mapfile -t queue < <(asset_refs "$dir/settings.html")
  while (( ${#queue[@]} > 0 && js_bundles < MAX_JS_BUNDLES )); do
    asset="${queue[0]}"; queue=("${queue[@]:1}")
    [[ "$seen" == *" $asset "* ]] && continue
    seen+="$asset "
    rm -f "$dir/bundle.js"
    code="$(to_code "$(curl -s -o "$dir/bundle.js" -w '%{http_code}' -b "$COOKIE_JAR" --max-time 20 \
      "http://127.0.0.1:8000/assets/${asset}" || true)")"
    [[ "$code" -eq 200 && -s "$dir/bundle.js" ]] || continue
    js_bundles=$((js_bundles + 1))
    scan_provider_strings "$dir/bundle.js"
    mapfile -t more < <(asset_refs "$dir/bundle.js")
    queue+=("${more[@]}")
  done
  if [[ "$js_bundles" -ge 1 && "$provider_hits" == "[]" ]]; then zero_provider_strings=true; fi
  rm -rf "$dir"
  say "GET /settings -> $settings_code, $js_bundles JS bundle(s) scanned, internal provider strings: $(jq -r 'if length == 0 then "none" else join(", ") end' <<<"$provider_hits")"
}
emit() {
  jq -cn \
    --arg kovoImage "$KOVO_IMAGE" --arg workerImage "$WORKER_IMAGE" --arg target "$TARGET" \
    --argjson budgetUsd "$BUDGET_JSON" --arg composeBaseUrl "$COMPOSE_BASE_URL" \
    --arg composeSha "$compose_sha" --arg seccompSha "$seccomp_sha" --arg usernsRestrict "$userns_restrict" \
    --argjson composeTopology "$compose_topology" --argjson composeTopologyOk "$compose_topology_ok" \
    --argjson proxyExecBlocked "$proxy_exec_blocked" \
    --argjson health "$health_code" --argjson uiUnauth "$ui_unauth_code" --argjson ui "$ui_code" \
    --argjson seedOk "$seed_ok" \
    --argjson profileModel "$profile_model" --argjson cliExit "$cli_exit" --argjson scan "$scan" \
    --argjson workerStarts "$worker_starts" --argjson workerBadExits "$worker_bad_exits" \
    --argjson serverRestarts "$server_restarts" --arg serverState "$server_state" \
    --argjson fatalMarkers "$fatal_markers" --arg serverBootError "$server_boot_error" \
    --arg runId "$run_id" --argjson runUi "$run_ui_code" --argjson workerHandshake "$worker_handshake_ok" \
    --argjson browserSandboxOk "$browser_sandbox_ok" --arg browserSandbox "$browser_sandbox_detail" \
    --argjson settingsHttp "$settings_code" --argjson jsBundles "$js_bundles" --argjson providerHits "$provider_hits" \
    --argjson zeroProvider "$zero_provider_strings" \
    '{kovoImage: $kovoImage, workerImage: $workerImage, target: $target, budgetUsd: $budgetUsd,
      composeSource: {baseUrl: $composeBaseUrl,
                      composeSha256: (if $composeSha == "" then null else $composeSha end),
                      seccompSha256: (if $seccompSha == "" then null else $seccompSha end)},
      apparmorRestrictUnprivilegedUserns: $usernsRestrict,
      composeTopologyOk: $composeTopologyOk, composeTopology: $composeTopology, dockerProxyExecBlocked: $proxyExecBlocked,
      healthHttp: $health, uiUnauthHttp: $uiUnauth, uiHttp: $ui, modelProfileSeeded: $seedOk, model: $profileModel,
      cliExit: $cliExit, runId: (if $runId == "" then null else $runId end), runUiHttp: $runUi,
      status: ($scan.status // null), phase: ($scan.phase // null),
      probes: ($scan.probes // 0), findings: ($scan.findings // 0), confirmed: ($scan.confirmed // 0),
      costUsd: ($scan.costUsd // 0), workerCount: ($scan.workerCount // 0),
      workerContainersStarted: $workerStarts, workerImageHandshakeOk: $workerHandshake,
      browserSandboxOk: $browserSandboxOk, browserSandbox: (if $browserSandbox == "" then null else $browserSandbox end),
      zeroInternalProviderStrings: $zeroProvider,
      providerStringScan: {settingsHttp: $settingsHttp, jsBundles: $jsBundles, hits: $providerHits},
      turnsUsed: ($scan.turnsUsed // 0), durableTranscriptTurns: ($scan.durableTranscriptTurns // 0),
      durableTranscriptSessions: ($scan.durableTranscriptSessions // 0),
      assignmentsWithTurns: ($scan.assignmentsWithTurns // 0), transcriptsMissing: ($scan.transcriptsMissing // 0),
      transcriptInspectionError: ($scan.transcriptInspectionError // null),
      phase0Completed: ($scan.phase0Completed // false), endpointsCount: ($scan.endpointsCount // 0),
      endpointOrigins: ($scan.endpointOrigins // 0),
      errors: {workerAssignmentsFailed: ($scan.workersFailed // 0), workerContainerCrashes: $workerBadExits,
               serverRestarts: $serverRestarts, serverState: $serverState,
               serverBootError: (if $serverBootError == "" then null else $serverBootError end),
               fatalLogMarkers: $fatalMarkers}}'
}
emitted=0; step=init
finish() {
  local rc=$?
  shred -u "$KEY_PATH" 2>/dev/null || rm -f "$KEY_PATH"
  shred -u "$COOKIE_JAR" 2>/dev/null || rm -f "$COOKIE_JAR"
  if [[ "$emitted" -eq 0 ]]; then
    printf 'KOVO_SMOKE_SUMMARY=%s\n' "$(emit | jq -c --arg step "$step" '. + {failedStep: $step}')"
    say "driver aborted during step '$step' (exit $rc)"
  fi
  exit "$rc"
}
trap finish EXIT

step=userns
# Ubuntu 23.10+/24.04 defaults kernel.apparmor_restrict_unprivileged_userns=1, which denies
# CLONE_NEWUSER to Chromium's sandbox even under apparmor=unconfined + docker/chromium-seccomp.json.
# Relax ONLY that host gate, exactly as docs/DOCKER.md and CI do; the seccomp allowlist still applies.
if [ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
  userns_restrict="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
fi
say "kernel.apparmor_restrict_unprivileged_userns: $userns_restrict"

step=docker-engine
docker_major="$(docker version --format '{{.Server.Version}}' | cut -d. -f1)"
if ! [[ "$docker_major" =~ ^[0-9]+$ ]] || (( docker_major < 26 )); then
  say "docker-compose.yml needs Docker Engine 26.0+ (named-volume subpath scratch); found '$docker_major'"
  exit 1
fi
say "$(docker compose version 2>/dev/null || echo 'docker compose: MISSING')"
docker compose version >/dev/null

step=fetch-compose
# The README topology, at the released tag: docker-compose.yml + docker/chromium-seccomp.json.
install -d -m 0755 "$COMPOSE_DIR" "$COMPOSE_DIR/docker"
curl -fsSL --proto '=https' --retry 3 --max-time 60 -o "$COMPOSE_DIR/docker-compose.yml" "$COMPOSE_BASE_URL/docker-compose.yml"
curl -fsSL --proto '=https' --retry 3 --max-time 60 -o "$COMPOSE_DIR/docker/chromium-seccomp.json" \
  "$COMPOSE_BASE_URL/docker/chromium-seccomp.json"
jq -e 'type == "object" and (.syscalls | type == "array")' "$COMPOSE_DIR/docker/chromium-seccomp.json" >/dev/null
compose_sha="$(sha256sum "$COMPOSE_DIR/docker-compose.yml" | cut -d' ' -f1)"
seccomp_sha="$(sha256sum "$COMPOSE_DIR/docker/chromium-seccomp.json" | cut -d' ' -f1)"
# Pin only the images under test; every other service setting comes from the released compose file.
cat > "$COMPOSE_DIR/compose.release-smoke.yml" <<YAML
services:
  kovo:
    image: ${KOVO_IMAGE}
    environment:
      KOVO_WORKER_IMAGE: ${WORKER_IMAGE}
YAML
export KOVO_VERSION="${KOVO_IMAGE##*:}"
"${COMPOSE[@]}" config -q
say "compose source: $COMPOSE_BASE_URL (docker-compose.yml sha256 ${compose_sha:0:12}, chromium-seccomp.json sha256 ${seccomp_sha:0:12})"

step=pull-images
say "pulling $KOVO_IMAGE, $WORKER_IMAGE, and the docker-proxy image"
docker pull -q "$KOVO_IMAGE" >/dev/null
docker pull -q "$WORKER_IMAGE" >/dev/null
"${COMPOSE[@]}" pull -q docker-proxy >/dev/null
docker image inspect --format '{{index .RepoDigests 0}}' "$KOVO_IMAGE" | sed 's/^/[vm] kovo digest: /' >&2 || true
docker image inspect --format '{{index .RepoDigests 0}}' "$WORKER_IMAGE" | sed 's/^/[vm] worker digest: /' >&2 || true

step=compose-up
say "docker compose up: docker-proxy (EXEC=0, internal bridge) + kovo (no docker.sock, DOCKER_HOST=docker-proxy)"
if ! "${COMPOSE[@]}" up -d --no-build --pull never >/dev/null 2>"$SMOKE_DIR/compose-up.err"; then
  say "docker compose up failed: $(sanitize_boot_log < "$SMOKE_DIR/compose-up.err" || true)"
  exit 1
fi
CONTAINER="$("${COMPOSE[@]}" ps -q kovo)"
PROXY_CONTAINER="$("${COMPOSE[@]}" ps -q docker-proxy)"
[[ -n "$CONTAINER" && -n "$PROXY_CONTAINER" ]] || { say "compose did not start both kovo and docker-proxy"; exit 1; }

step=compose-topology
compose_topology="$(docker inspect "$CONTAINER" "$PROXY_CONTAINER" | jq -c '.[0] as $k | .[1] as $p | {
  kovoNoDockerSocket: ([$k.Mounts[]? | select(.Destination == "/var/run/docker.sock")] | length == 0),
  kovoDockerHostIsProxy: ([$k.Config.Env[]? | select(. == "DOCKER_HOST=tcp://docker-proxy:2375")] | length == 1),
  kovoCapDropAll: ([($k.HostConfig.CapDrop // [])[] | ascii_upcase | select(test("^(CAP_)?ALL$"))] | length >= 1),
  kovoNoNewPrivileges: ([($k.HostConfig.SecurityOpt // [])[] | select(startswith("no-new-privileges"))] | length >= 1),
  kovoChromiumSeccomp: ([($k.HostConfig.SecurityOpt // [])[] | select(startswith("seccomp=") and . != "seccomp=unconfined")] | length == 1),
  kovoInit: ($k.HostConfig.Init == true),
  kovoUnprivileged: ($k.HostConfig.Privileged == false and (($k.HostConfig.CapAdd // []) | length == 0)),
  proxyExecDisabled: ([$p.Config.Env[]? | select(. == "EXEC=0")] | length == 1),
  proxySocketReadOnly: ([$p.Mounts[]? | select(.Destination == "/var/run/docker.sock" and .RW == false)] | length == 1)
}' 2>/dev/null || echo '{}')"
jq -e 'type == "object" and length > 0' >/dev/null 2>&1 <<<"$compose_topology" || compose_topology='{}'
if jq -e 'length > 0 and all(.[]; . == true)' >/dev/null 2>&1 <<<"$compose_topology"; then compose_topology_ok=true; fi
say "compose topology: $(jq -r 'to_entries | map("\(.key)=\(.value)") | join(" ")' <<<"$compose_topology")"

health_code="$(wait_for_health 8000)"
step=http-checks
: > "$COOKIE_JAR"
read -r ui_unauth_code ui_code < <(ui_session_check "$CONTAINER" 8000 /data/bootstrap)
say "GET /health -> $health_code, unauthenticated GET / -> $ui_unauth_code, bootstrap-session GET / -> $ui_code"

# Seed the profile right away so the VM-side key file is shredded as early as possible.
step=seed-model-profile
seed_out="$(docker exec -i -w /app \
  -e SMOKE_DATA_DIR="$DATA_DIR" -e SMOKE_MODEL_NAME -e SMOKE_MODEL_ENDPOINT -e SMOKE_MODEL_ID -e SMOKE_MODEL_PROTOCOL \
  "$CONTAINER" node --input-type=module -e "$(cat "$SMOKE_DIR/seed.mjs")" < "$KEY_PATH" 2>/dev/null | tail -n 1 || true)"
shred -u "$KEY_PATH" 2>/dev/null || rm -f "$KEY_PATH"
if jq -e '.ok == true' >/dev/null 2>&1 <<<"$seed_out"; then
  seed_ok=true
  profile_model="$(jq -c '.model' <<<"$seed_out")"
  say "model profile seeded: $(jq -r '.model + " (" + .protocol + ")"' <<<"$seed_out")"
else
  say "model profile seeding FAILED: $(jq -r '.error // "unknown error"' <<<"$seed_out" 2>/dev/null || echo 'unparseable output')"
fi

step=docker-proxy-exec-denied
# Live proof the kovo container reaches Docker ONLY through docker-proxy with EXEC disabled.
proxy_exec_out="$(timeout 30 docker exec "$CONTAINER" docker exec "$PROXY_CONTAINER" true 2>&1 || true)"
if grep -qiE '403|forbidden' <<<"$proxy_exec_out"; then proxy_exec_blocked=true; fi
say "docker exec via docker-proxy from kovo: $([[ "$proxy_exec_blocked" == true ]] && echo 'denied (403, EXEC=0)' || echo 'NOT denied')"

step=worker-image-handshake
# A clean target (findings == 0) legitimately spawns zero replay-verification worker containers, so
# prove the published worker image itself boots in this clean VM THROUGH docker-proxy (EXEC=0): the
# kovo container's Docker client starts a ~2s hardened sibling (UID 10001, --network none,
# --read-only, cap-drop ALL, no-new-privileges) that must print the sentinel.
WORKER_SENTINEL=KOVO_WORKER_HANDSHAKE_OK
worker_handshake_out="$(timeout 90 docker exec "$CONTAINER" docker run --rm --pull never --user 10001:10001 --read-only \
  --network none --cap-drop ALL --security-opt no-new-privileges:true --entrypoint node "$WORKER_IMAGE" -e '
    const fs = require("node:fs");
    if (process.getuid() !== 10001) throw new Error("worker uid " + process.getuid());
    fs.accessSync("/opt/kovo-worker/bridge.ts", fs.constants.R_OK);
    console.log(JSON.stringify({ sentinel: process.argv[1], ok: true, uid: process.getuid() }));
  ' "$WORKER_SENTINEL" 2>/dev/null || true)"
if jq -e --arg s "$WORKER_SENTINEL" '.sentinel == $s and .ok == true and .uid == 10001' >/dev/null 2>&1 \
  <<<"$(tail -n 1 <<<"$worker_handshake_out")"; then
  worker_handshake_ok=true
  say "worker image handshake OK via docker-proxy (UID 10001, --network none, --read-only, cap-drop ALL)"
else
  say "worker image handshake FAILED: $WORKER_IMAGE did not print the ok sentinel through docker-proxy"
fi
# end worker-image-handshake

step=provider-strings
provider_strings_check

step=browser-sandbox
# Real "Sign in with browser" (chromiumSandbox: true) inside the running compose kovo container.
LOGIN_PASS="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
docker run -d --name "$LOGIN_FIXTURE" --restart no --network "${COMPOSE_PROJECT}_default" --network-alias "$LOGIN_ALIAS" \
  --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint node "$KOVO_IMAGE" -e "$(cat "$SMOKE_DIR/login-fixture.cjs")" "$LOGIN_PORT" "$LOGIN_USER" "$LOGIN_PASS" >/dev/null || true
login_ready=0
for _ in $(seq 1 40); do
  if docker exec "$CONTAINER" node -e '
    fetch(process.argv[1], { signal: AbortSignal.timeout(2000) }).then(r => process.exit(r.status === 200 ? 0 : 1), () => process.exit(1))
  ' "http://${LOGIN_ALIAS}:${LOGIN_PORT}/health" >/dev/null 2>&1; then login_ready=1; break; fi
  sleep 0.5
done
browser_out=""; procs_out=""
if [[ "$login_ready" -eq 1 ]]; then
  browser_out="$(timeout 150 docker exec -u 10001:10001 -w /app "$CONTAINER" env -u KOVO_INSECURE_NO_SANDBOX \
    node "${NODE_FLAGS[@]}" --input-type=module -e "$(cat "$SMOKE_DIR/browser-sandbox.mjs")" \
    "http://${LOGIN_ALIAS}:${LOGIN_PORT}" "$LOGIN_USER" "$LOGIN_PASS" 2>&1 || true)"
  procs_out="$(docker exec "$CONTAINER" node -e "$(cat "$SMOKE_DIR/procs-check.cjs")" 2>/dev/null | tail -n 1 || true)"
fi
LOGIN_PASS=""
docker rm -f "$LOGIN_FIXTURE" >/dev/null 2>&1 || true
browser_line="$(grep -m1 '^KOVO_BROWSER_SANDBOX_OK chromiumSandbox=true ' <<<"$browser_out" || true)"
if [[ -n "$browser_line" ]] && ! grep -qiE 'No usable sandbox|--no-sandbox' <<<"$browser_out" \
  && jq -e '.chromium == 0 and .zombies == 0' >/dev/null 2>&1 <<<"$procs_out"; then
  browser_sandbox_ok=true
  browser_sandbox_detail="${browser_line#KOVO_BROWSER_SANDBOX_OK } leftoverChromium=0 zombies=0"
elif [[ "$login_ready" -ne 1 ]]; then
  browser_sandbox_detail="login fixture unreachable from kovo"
else
  # Only our own fixed FAIL/sandbox diagnostics or the process counters; URLs redacted, one line.
  browser_sandbox_detail="$( { grep -m1 -oE 'FAIL [^"]*|No usable sandbox[^"]*' <<<"$browser_out" \
    || printf 'procs %s\n' "${procs_out:-unavailable}"; } | head -n 1 \
    | sed -E 's#[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]"<>]+#<url>#g' | tr -cd '[:print:]' | cut -c1-200 || true)"
fi
say "browser sandbox (chromiumSandbox: true sign-in, 0 zombies): $browser_sandbox_ok${browser_sandbox_detail:+ ($browser_sandbox_detail)}"

step=bounded-scan
start_ts="$(date +%s)"
if [[ "$seed_ok" == "true" && "$health_code" == "200" ]]; then
  say "running bounded scan: budget \$$BUDGET_USD / $BUDGET_REQUESTS requests / ${DURATION_MIN}m"
  set +e
  docker exec -w /app "$CONTAINER" node "${NODE_FLAGS[@]}" \
    scripts/cli.ts scan --origin "$TARGET" --budget-usd "$BUDGET_USD" --budget-requests "$BUDGET_REQUESTS" \
    --timeout-sec "$(( DURATION_MIN * 60 ))" --fail-on critical --output-dir "$OUT_DIR" \
    > "$SMOKE_DIR/cli.log" 2>&1
  cli_exit=$?
  set -e
  run_id="$(docker exec "$CONTAINER" cat "$OUT_DIR/summary.json" 2>/dev/null | jq -r '.runId // empty' 2>/dev/null || true)"
  if [[ -n "$run_id" ]]; then
    # Counters + on-disk durable transcript / phase0 / endpoint inspection of $DATA_DIR/kovo.sqlite
    # and $DATA_DIR/agent-sessions/*.sqlite (see summary_js).
    scan="$(docker exec -w /app -e SMOKE_DATA_DIR="$DATA_DIR" -e SMOKE_RUN_ID="$run_id" "$CONTAINER" \
      node --input-type=module -e "$(cat "$SMOKE_DIR/summary.mjs")" 2>/dev/null | tail -n 1 || true)"
    jq -e 'type == "object"' >/dev/null 2>&1 <<<"$scan" || scan='{}'
    say "durable transcripts: turnsUsed=$(jq -r '.turnsUsed // 0' <<<"$scan") durableTranscriptTurns=$(jq -r '.durableTranscriptTurns // 0' <<<"$scan") phase0Completed=$(jq -r '.phase0Completed // false' <<<"$scan") endpointsCount=$(jq -r '.endpointsCount // 0' <<<"$scan")"
  else
    # Only short [kovo]-prefixed diagnostics, never raw bodies.
    grep -E '^\[kovo\]' "$SMOKE_DIR/cli.log" | head -n 5 | cut -c1-200 | sed 's/^/[vm] cli: /' >&2 || true
  fi
fi
end_ts="$(date +%s)"

step=run-ui-check
# `kovo scan` keeps its run in its own data dir ($DATA_DIR = <output-dir>/data), held under an
# exclusive process lock while the scan runs, so the long-lived server on /data cannot render it.
# Once the CLI has exited, boot a short-lived run-view server from the SAME compose `kovo` service
# (`docker compose run`) on $DATA_DIR, repeat the bootstrap handshake into the existing cookie jar,
# and require the authenticated SSR run page GET /runs/<runId> to answer 200.
if [[ -n "$run_id" ]]; then
  if [[ "$run_id" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
    "${COMPOSE[@]}" run -d --no-deps --name "$VIEW_CONTAINER" -p "127.0.0.1:${VIEW_PORT}:8000" \
      -e KOVO_PORT="$VIEW_PORT" -e KOVO_DATA_DIR="$DATA_DIR" kovo >/dev/null 2>&1 || true
    if [[ "$(wait_for_health "$VIEW_PORT")" -eq 200 ]]; then
      read -r view_unauth_code view_ui_code < <(ui_session_check "$VIEW_CONTAINER" "$VIEW_PORT" "$DATA_DIR/bootstrap")
      if [[ "$view_ui_code" -eq 200 ]]; then
        run_ui_code="$(to_code "$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIE_JAR" --max-time 30 \
          "http://127.0.0.1:${VIEW_PORT}/runs/${run_id}" || true)")"
      fi
      say "run-view server: unauthenticated GET / -> $view_unauth_code, bootstrap-session GET / -> $view_ui_code"
    else
      say "run-view server did not become healthy: $(docker logs --tail 25 "$VIEW_CONTAINER" 2>&1 | sanitize_boot_log || true)"
    fi
  else
    say "summary.json runId has an unexpected format; skipping the run-view check"
  fi
  say "authenticated GET /runs/<runId> -> $run_ui_code"
fi

step=collect-telemetry

worker_starts="$(docker events --since "$start_ts" --until "$end_ts" --filter type=container \
  --filter "image=$WORKER_IMAGE" --filter event=start --format '{{.Action}}' 2>/dev/null | wc -l | tr -d ' ')"
worker_bad_exits="$(docker events --since "$start_ts" --until "$end_ts" --filter type=container \
  --filter "image=$WORKER_IMAGE" --filter event=die --format '{{index .Actor.Attributes "exitCode"}}' 2>/dev/null \
  | grep -cvE '^(0|137|143)$' || true)"
server_restarts="$(docker inspect -f '{{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo 0)"
[[ "$server_restarts" =~ ^[0-9]+$ ]] || server_restarts=0
server_state="$(docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || echo missing)"
if [[ "$server_state" != "running" ]]; then
  # Surface boot crashes (e.g. ERR_MODULE_NOT_FOUND from an --omit=dev image) as one sanitized line.
  server_exit="$(docker inspect -f '{{.State.ExitCode}}' "$CONTAINER" 2>/dev/null || true)"
  [[ "$server_exit" =~ ^[0-9]+$ ]] || server_exit='?'
  server_boot_error="$(docker logs --tail 25 "$CONTAINER" 2>&1 | sanitize_boot_log || true)"
  server_boot_error="exit ${server_exit}: ${server_boot_error:-no error line in last 25 log lines}"
  say "server container is '$server_state': $server_boot_error"
fi
fatal_markers="$( { docker logs "$CONTAINER" 2>&1; docker logs "$VIEW_CONTAINER" 2>&1; cat "$SMOKE_DIR/cli.log" 2>/dev/null; } \
  | grep -cE 'Uncaught|unhandledRejection|FATAL ERROR|Segmentation fault|JavaScript heap out of memory' || true)"

summary="$(emit)"
emitted=1
printf 'KOVO_SMOKE_SUMMARY=%s\n' "$summary"
jq -e '
  .healthHttp == 200 and (.uiUnauthHttp == 401 or .uiUnauthHttp == 200) and .uiHttp == 200 and .modelProfileSeeded == true and
  .status == "complete" and (.cliExit == 0 or .cliExit == 2) and
  (.runId == null or .runUiHttp == 200) and
  ((.costUsd // 0) <= (.budgetUsd // 0)) and
  (.composeTopologyOk == true) and (.dockerProxyExecBlocked == true) and
  ((.workerCount // 0) >= 1 or (.workerContainersStarted // 0) >= 1) and (.workerImageHandshakeOk == true) and
  (.zeroInternalProviderStrings == true) and
  (.browserSandboxOk == true) and
  ((.turnsUsed // 0) == 0 or (.durableTranscriptTurns // 0) > 0) and
  (.phase0Completed == true or (.endpointsCount // 0) >= 1) and
  .errors.workerContainerCrashes == 0 and
  .errors.serverRestarts == 0 and .errors.serverState == "running" and .errors.fatalLogMarkers == 0
' >/dev/null <<<"$summary"
EOF
}

# Human-readable hard-invariant breakdown of a scorecard JSON (stdin). Mirrors the driver's final
# `jq -e` gate one row per invariant so a FAIL names the exact broken invariant.
print_invariants() {
  jq -r '
    def mark(ok): if ok then "PASS" else "FAIL" end;
    [
      ["health/auth (/health 200, GET / 401 -> bootstrap 200)", (.healthHttp == 200 and (.uiUnauthHttp == 401 or .uiUnauthHttp == 200) and .uiHttp == 200), "health=\(.healthHttp) unauth=\(.uiUnauthHttp) ui=\(.uiHttp)"],
      ["scan complete + run view", (.modelProfileSeeded == true and .status == "complete" and (.cliExit == 0 or .cliExit == 2) and (.runId == null or .runUiHttp == 200)), "status=\(.status) cliExit=\(.cliExit) runUiHttp=\(.runUiHttp)"],
      ["cost within budget", ((.costUsd // 0) <= (.budgetUsd // 0)), "costUsd=\(.costUsd) budgetUsd=\(.budgetUsd)"],
      ["composeTopologyOk (README compose + docker-proxy)", (.composeTopologyOk == true), "composeTopologyOk=\(.composeTopologyOk)"],
      ["dockerProxyExecBlocked (EXEC: \"0\")", (.dockerProxyExecBlocked == true), "dockerProxyExecBlocked=\(.dockerProxyExecBlocked)"],
      ["workers + workerImageHandshakeOk (via docker-proxy)", (((.workerCount // 0) >= 1 or (.workerContainersStarted // 0) >= 1) and .workerImageHandshakeOk == true), "workerCount=\(.workerCount) workerContainersStarted=\(.workerContainersStarted) workerImageHandshakeOk=\(.workerImageHandshakeOk)"],
      ["zeroInternalProviderStrings (/settings + JS bundles)", (.zeroInternalProviderStrings == true), "zeroInternalProviderStrings=\(.zeroInternalProviderStrings) settingsHttp=\(.providerStringScan.settingsHttp) jsBundles=\(.providerStringScan.jsBundles) hits=\(.providerStringScan.hits | length)"],
      ["browserSandboxOk (chromiumSandbox: true sign-in, 0 zombies)", (.browserSandboxOk == true), "browserSandboxOk=\(.browserSandboxOk)"],
      ["durable transcripts (turnsUsed > 0 => durableTranscriptTurns > 0)", ((.turnsUsed // 0) == 0 or (.durableTranscriptTurns // 0) > 0), "turnsUsed=\(.turnsUsed) durableTranscriptTurns=\(.durableTranscriptTurns) transcriptsMissing=\(.transcriptsMissing)"],
      ["phase0Completed or endpointsCount >= 1", (.phase0Completed == true or (.endpointsCount // 0) >= 1), "phase0Completed=\(.phase0Completed) endpointsCount=\(.endpointsCount)"],
      ["zero crashes", (.errors.workerContainerCrashes == 0 and .errors.serverRestarts == 0 and .errors.serverState == "running" and .errors.fatalLogMarkers == 0), "crashes=\(.errors.workerContainerCrashes) restarts=\(.errors.serverRestarts) state=\(.errors.serverState) fatal=\(.errors.fatalLogMarkers)"]
    ][] | "  [\(mark(.[1]))] \(.[0]): \(.[2])"'
}

run_vm_smoke() {
  vm_ssh 'mkdir -p /tmp/kovo-smoke && cat > /tmp/kovo-smoke/driver.sh' < <(vm_driver_sh)
  vm_ssh 'cat > /tmp/kovo-smoke/seed.mjs' < <(seed_profile_js)
  vm_ssh 'cat > /tmp/kovo-smoke/summary.mjs' < <(summary_js)
  vm_ssh 'cat > /tmp/kovo-smoke/login-fixture.cjs' < <(login_fixture_js)
  vm_ssh 'cat > /tmp/kovo-smoke/browser-sandbox.mjs' < <(browser_sandbox_js)
  vm_ssh 'cat > /tmp/kovo-smoke/procs-check.cjs' < <(procs_check_js)
  transfer_key

  local remote_cmd output rc=0
  remote_cmd="$(printf 'sudo env SMOKE_MODEL_NAME=%q SMOKE_MODEL_ENDPOINT=%q SMOKE_MODEL_ID=%q SMOKE_MODEL_PROTOCOL=%q bash /tmp/kovo-smoke/driver.sh %q %q %q %q %q %q %q' \
    "$MODEL_NAME" "$MODEL_ENDPOINT" "$MODEL_ID" "$MODEL_PROTOCOL" \
    "$KOVO_IMAGE" "$WORKER_IMAGE" "$TARGET" "$BUDGET_USD" "$DURATION_MIN" "$BUDGET_REQUESTS" "$COMPOSE_BASE_URL")"
  local overall_timeout=$(( DURATION_MIN * 60 + 1500 ))
  output="$(timeout --kill-after=30 "$overall_timeout" ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" "$remote_cmd")" || rc=$?

  local summary
  summary="$(printf '%s\n' "$output" | sed -n 's/^KOVO_SMOKE_SUMMARY=//p' | tail -n 1)"
  [[ -n "$summary" ]] || die "VM smoke produced no structured summary (driver exit $rc)."

  printf '\nRelease Smoke Scorecard (VM)\n'
  if command -v jq >/dev/null 2>&1; then
    jq . <<<"$summary"
    printf 'Hard invariants:\n'
    print_invariants <<<"$summary" || true
  else
    printf '%s\n' "$summary"
  fi
  if [[ "$rc" -ne 0 ]]; then
    printf 'SMOKE: FAIL (driver exit %s)\n' "$rc"
    return 1
  fi
  printf 'SMOKE: PASS\n'
}

main() {
  parse_args "$@"
  validate_args

  if [[ "$CHECK_PREREQS_ONLY" -eq 1 ]]; then
    printf 'Prerequisite check (%s):\n' "$SCRIPT_NAME"
    if check_prereqs; then exit 0; fi
    exit 3
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    print_plan
    printf 'Prerequisites (informational in --dry-run):\n'
    check_prereqs || true
    printf 'DRY RUN: no VM booted, no keys read.\n'
    exit 0
  fi

  printf 'Prerequisite check:\n' >&2
  check_prereqs >&2 || { log "Missing prerequisites; run with --check-prereqs for install hints."; exit 3; }
  discover_key_file
  log "openrouter key: using $KEY_FILE (value redacted)"

  install_traps
  ensure_base_image
  if [[ "$USE_DOCKER_BASE" -eq 1 ]]; then
    ensure_docker_base_image
    BOOT_BASE_IMG="$DOCKER_BASE_IMG"
  else
    log "docker-ready base: disabled (--no-docker-cache); installing Docker via cloud-init on this run"
    BOOT_BASE_IMG="$CACHE_DIR/$UBUNTU_IMAGE_NAME"
  fi
  boot_vm
  wait_for_vm
  run_vm_smoke
}

# Allow `source scripts/release-smoke-vm.sh` (tests exercise sanitize_boot_log) without running main.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
