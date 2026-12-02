#!/usr/bin/env bash
# release-smoke-vm.sh — clean-room KVM/QEMU release smoke test for published Kovo images.
#
# Boots an ephemeral Ubuntu 24.04 (noble) cloud VM from a cached, read-only, secret-free
# Docker-ready golden base image (docker.io + curl + jq pre-baked once; ~12s to `docker pull`), pulls the released `ghcr.io/<owner>/kovo:<version>` + `ghcr.io/<owner>/kovo-worker:<version>`
# images, starts the Kovo server container (host docker.sock mounted so it spawns sibling worker
# containers), checks `GET /health`, a fail-closed unauthenticated `GET /`, and the one-time
# bootstrap-secret -> session-cookie -> `GET /` flow, seeds the OpenRouter DeepSeek V4.1 Flash
# model profile, runs one bounded live defensive scan against `--target`, checks the authenticated
# SSR run page `GET /runs/<runId>`, prints a structured scorecard, and destroys the VM on every
# exit path.
#
# Docker-ready base image (`$CACHE_DIR/ubuntu-24.04-docker-ready-<bakeHash>.qcow2`):
#   * Keyed by a short SHA256 of (verified upstream base image SHA256 + bake cloud-init spec + bake
#     schema version), so it re-bakes automatically when either input changes (`--rebuild-base`
#     forces it; `--no-docker-cache` skips it and installs Docker from scratch on every run).
#   * Baked once in a temporary build VM that gets NO SSH key, NO API key, NO Docker images, and NO
#     /data: cloud-init installs only docker.io, curl, jq, then scrubs authorized_keys, SSH host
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
#        [--budget-usd 0.50] [--duration-min 5] [--image-owner kovo-sh] [--key-file <path>]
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
readonly DOCKER_BASE_BAKE_SCHEMA="1"
readonly BAKE_DISK_SIZE="8G"
readonly BAKE_TIMEOUT_SEC=1200

VERSION=""
TARGET="https://will.dyad.sh/"
BUDGET_USD="0.50"
DURATION_MIN="5"
BUDGET_REQUESTS="500"
IMAGE_OWNER="kovo-sh"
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
Usage: bash scripts/release-smoke-vm.sh --version <vX.Y.Z> [options]

Clean-room KVM/QEMU smoke test for a published Kovo release (ephemeral Ubuntu 24.04 VM).

Options:
  --version <vX.Y.Z>     Release tag to smoke (required; strict semver with leading 'v')
  --target <url>         Live scan target (default: https://will.dyad.sh/)
  --budget-usd <n>       Max LLM spend for the bounded scan (default: 0.50)
  --duration-min <n>     Max scan duration in minutes, 1-60 (default: 5)
  --budget-requests <n>  Max brokered requests for the bounded scan (default: 500)
  --image-owner <owner>  GHCR namespace owner (default: kovo-sh)
  --key-file <path>      Owner-only (0600) OpenRouter key file. Default: auto-discover the enabled
                         OpenRouter profile credential in $KOVO_DATA_DIR (~/guardian-data)/credentials/,
                         else ~/.config/guardian-fixtures/openrouter.key. The value is never printed.
  --rebuild-base         Discard and re-bake the cached read-only Docker-ready base image.
  --no-docker-cache      Skip the Docker-ready base; boot the raw Ubuntu image and apt-install
                         docker.io/curl/jq via cloud-init on this run (slow legacy path).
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
      --key-file) need_value "$1" "${2-}"; KEY_FILE="$2"; shift 2 ;;
      --rebuild-base) REBUILD_BASE=1; shift ;;
      --no-docker-cache) USE_DOCKER_BASE=0; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --check-prereqs) CHECK_PREREQS_ONLY=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage_error "Unknown flag: $1" ;;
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
  KOVO_IMAGE="ghcr.io/${IMAGE_OWNER}/kovo:${VERSION}"
  WORKER_IMAGE="ghcr.io/${IMAGE_OWNER}/kovo-worker:${VERSION}"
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
    seed_desc="secret-free cloud-init seed ISO (docker.io, curl, jq; ZERO API keys)"
  fi
  cat <<EOF
Release smoke plan (redacted):
  version:          $VERSION
  server image:     $KOVO_IMAGE
  worker image:     $WORKER_IMAGE
  target:           $TARGET
  budget:           \$$BUDGET_USD USD, $BUDGET_REQUESTS requests, ${DURATION_MIN} min
  model:            $MODEL_NAME ($MODEL_ID, $MODEL_PROTOCOL @ $MODEL_ENDPOINT)
  openrouter key:   $key_desc
  base image cache: $CACHE_DIR/$UBUNTU_IMAGE_NAME
  docker-ready base: $base_desc
Steps:
  1. Download + SHA256-verify $UBUNTU_IMAGE_NAME once ($UBUNTU_IMAGE_BASE_URL) into the cache.
  2. Docker-ready base (unless --no-docker-cache): verify the cached 0444 golden image's SHA256, else bake it once
     in a keyless build VM (docker.io, curl, jq only; scrub authorized_keys, SSH host keys, /var/lib/cloud/instances,
     /etc/machine-id; clean poweroff; flatten; chmod 444; atomic mv). ZERO API keys, Docker images, /data, SSH keys.
  3. mktemp workdir; qemu-img create -f qcow2 -F qcow2 -b <$boot_desc> overlay.qcow2 $VM_DISK_SIZE (disposable CoW).
  4. Generate ephemeral Ed25519 SSH keypair + $seed_desc.
  5. Boot qemu-system-x86_64 -enable-kvm -m $VM_MEMORY_MB -smp $VM_CPUS with hostfwd 127.0.0.1:<free port> -> :22.
  6. trap cleanup EXIT/INT/TERM: SIGTERM -> SIGKILL QEMU, rm -rf workdir (overlay, seed ISO, SSH key) + any bake workdir.
  7. Wait for SSH, cloud-init completion, and Docker readiness inside the VM.
  8. Stream the OpenRouter key over SSH stdin into a 0600 temp file in the VM (never argv, never logged).
  9. docker pull $KOVO_IMAGE and $WORKER_IMAGE; hardened ~2s $WORKER_IMAGE handshake (UID 10001, --network none,
     --read-only, cap-drop ALL) -> workerImageHandshakeOk; run kovo with /var/run/docker.sock mounted, KOVO_WORKER_IMAGE=$WORKER_IMAGE.
 10. Assert GET /health == 200, unauthenticated GET / == 401, and bootstrap-session GET / == 200.
 11. Seed '$MODEL_NAME' via docker exec -i stdin (live connection check), shred the VM key file.
 12. kovo scan --origin $TARGET --budget-usd $BUDGET_USD --budget-requests $BUDGET_REQUESTS --timeout-sec $((DURATION_MIN * 60)) --fail-on critical.
 13. Authenticated run-view check: boot a short-lived run-view server on the scan's data dir, bootstrap into the cookie
     jar, and require GET /runs/<runId> == 200 (runUiHttp).
 14. Emit structured JSON summary (status, probes, findings, costUsd, workerCount, runUiHttp, errors); require
     status=complete, workerCount >= 1 or workerContainersStarted >= 1 (a clean target may replay-verify nothing),
     workerImageHandshakeOk=true, runUiHttp=200, zero crashes. Destroy the VM.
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
# SSH; it installs docker.io/curl/jq, scrubs per-instance state, reports a result marker on the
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
  log "docker-ready base: one-time bake of $name (docker.io, curl, jq only; no SSH/API keys, no images)"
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
    || die "Docker-ready base bake did not report success (docker.io/curl/jq install or clean-room scrub failed); nothing cached."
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
      # docker.io/curl/jq are pre-baked into the read-only Docker-ready base: no apt-get at boot.
      printf 'package_update: false\npackage_upgrade: false\n'
    else
      cat <<'EOF'
package_update: true
packages:
  - docker.io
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

boot_vm() {
  WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-release-vm.XXXXXXXX")"
  chmod 700 -- "$WORKDIR"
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
summary_js() {
  cat <<'EOF'
import { Store } from '/app/src/server/store.ts'
const storage = new Store(process.env.SMOKE_DATA_DIR, { autoRecover: false })
try {
  const runId = process.env.SMOKE_RUN_ID
  const run = storage.run(runId)
  const workers = storage.workerList(runId)
  const detail = storage.runDetail(runId)
  const findings = Array.isArray(detail?.findings) ? detail.findings : []
  console.log(JSON.stringify({
    runId,
    status: run.status,
    phase: run.phase ?? null,
    probes: Number(run.spentRequests ?? 0),
    findings: findings.length,
    confirmed: findings.filter(f => f.status === 'confirmed').length,
    costUsd: Number(Number(run.spentUsd ?? 0).toFixed(4)),
    tokens: Number(run.spentTokens ?? 0),
    turns: Number(run.turnsUsed ?? 0),
    workerCount: workers.length,
    workersFailed: workers.filter(w => w.status === 'failed').length,
  }))
} catch (err) {
  console.log(JSON.stringify({ error: String(err instanceof Error ? err.message : err).slice(0, 200) }))
  process.exitCode = 1
} finally {
  storage.close()
}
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
vm_driver_sh() {
  printf '#!/usr/bin/env bash\n'
  declare -f sanitize_boot_log
  cat <<'EOF'
set -euo pipefail
umask 077
KOVO_IMAGE="$1"; WORKER_IMAGE="$2"; TARGET="$3"; BUDGET_USD="$4"; DURATION_MIN="$5"; BUDGET_REQUESTS="$6"
SMOKE_DIR=/tmp/kovo-smoke
KEY_PATH="$SMOKE_DIR/openrouter.key"
COOKIE_JAR="$SMOKE_DIR/cookies.txt"
CONTAINER=kovo-release-smoke
VIEW_CONTAINER=kovo-release-smoke-run-view
VIEW_PORT=8001
DATA_DIR=/data/release-smoke/data
OUT_DIR=/data/release-smoke
say() { printf '[vm] %s\n' "$*" >&2; }
health_code=0; ui_unauth_code=0; ui_code=0; seed_ok=false; profile_model=null; cli_exit=-1
scan='{}'; worker_starts=0; worker_bad_exits=0; server_restarts=0; server_state=unknown; fatal_markers=0
server_boot_error=""; run_id=""; run_ui_code=0; worker_handshake_ok=false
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
emit() {
  jq -cn \
    --arg kovoImage "$KOVO_IMAGE" --arg workerImage "$WORKER_IMAGE" --arg target "$TARGET" \
    --argjson health "$health_code" --argjson uiUnauth "$ui_unauth_code" --argjson ui "$ui_code" \
    --argjson seedOk "$seed_ok" \
    --argjson profileModel "$profile_model" --argjson cliExit "$cli_exit" --argjson scan "$scan" \
    --argjson workerStarts "$worker_starts" --argjson workerBadExits "$worker_bad_exits" \
    --argjson serverRestarts "$server_restarts" --arg serverState "$server_state" \
    --argjson fatalMarkers "$fatal_markers" --arg serverBootError "$server_boot_error" \
    --arg runId "$run_id" --argjson runUi "$run_ui_code" --argjson workerHandshake "$worker_handshake_ok" \
    '{kovoImage: $kovoImage, workerImage: $workerImage, target: $target,
      healthHttp: $health, uiUnauthHttp: $uiUnauth, uiHttp: $ui, modelProfileSeeded: $seedOk, model: $profileModel,
      cliExit: $cliExit, runId: (if $runId == "" then null else $runId end), runUiHttp: $runUi,
      status: ($scan.status // null), phase: ($scan.phase // null),
      probes: ($scan.probes // 0), findings: ($scan.findings // 0), confirmed: ($scan.confirmed // 0),
      costUsd: ($scan.costUsd // 0), workerCount: ($scan.workerCount // 0),
      workerContainersStarted: $workerStarts, workerImageHandshakeOk: $workerHandshake,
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

step=pull-images
say "pulling $KOVO_IMAGE and $WORKER_IMAGE"
docker pull -q "$KOVO_IMAGE" >/dev/null
docker pull -q "$WORKER_IMAGE" >/dev/null
docker image inspect --format '{{index .RepoDigests 0}}' "$KOVO_IMAGE" | sed 's/^/[vm] kovo digest: /' >&2 || true
docker image inspect --format '{{index .RepoDigests 0}}' "$WORKER_IMAGE" | sed 's/^/[vm] worker digest: /' >&2 || true

step=worker-image-handshake
# A clean target (findings == 0) legitimately spawns zero replay-verification worker containers, so
# prove the published worker image itself boots in this clean VM: a ~2s hardened sibling container
# (UID 10001, --network none, --read-only, cap-drop ALL, no-new-privileges) must print the sentinel.
WORKER_SENTINEL=KOVO_WORKER_HANDSHAKE_OK
worker_handshake_out="$(timeout 60 docker run --rm --pull never --user 10001:10001 --read-only --network none \
  --cap-drop ALL --security-opt no-new-privileges:true --entrypoint node "$WORKER_IMAGE" -e '
    const fs = require("node:fs");
    if (process.getuid() !== 10001) throw new Error("worker uid " + process.getuid());
    fs.accessSync("/opt/kovo-worker/bridge.ts", fs.constants.R_OK);
    console.log(JSON.stringify({ sentinel: process.argv[1], ok: true, uid: process.getuid() }));
  ' "$WORKER_SENTINEL" 2>/dev/null || true)"
if jq -e --arg s "$WORKER_SENTINEL" '.sentinel == $s and .ok == true and .uid == 10001' >/dev/null 2>&1 \
  <<<"$(tail -n 1 <<<"$worker_handshake_out")"; then
  worker_handshake_ok=true
  say "worker image handshake OK (UID 10001, --network none, --read-only, cap-drop ALL)"
else
  say "worker image handshake FAILED: $WORKER_IMAGE did not print the ok sentinel"
fi

sock_gid="$(stat -c '%g' /var/run/docker.sock)"
docker_major="$(docker version --format '{{.Server.Version}}' | cut -d. -f1)"
scratch_args=()
if [[ "$docker_major" =~ ^[0-9]+$ ]] && (( docker_major >= 26 )); then
  docker volume create kovo_scratch >/dev/null
  scratch_args=(-v kovo_scratch:/scratch -e KOVO_WORKER_SCRATCH_VOLUME=kovo_scratch)
else
  install -d -o 10001 -g 10001 -m 0700 /var/lib/kovo-scratch
  scratch_args=(-v /var/lib/kovo-scratch:/scratch -e KOVO_HOST_SCRATCH_DIR=/var/lib/kovo-scratch)
fi
docker volume create kovo_data >/dev/null
# Shared by the long-lived server and the post-scan run-view server (one config path).
server_args=(--restart no
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$sock_gid"
  -v kovo_data:/data "${scratch_args[@]}"
  -e PORT=8000 -e KOVO_PORT=8000 -e KOVO_LISTEN_HOST=0.0.0.0
  -e KOVO_WORKER_AUTO_PULL=1 -e KOVO_CONTAINER_SCRATCH_DIR=/scratch
  -e KOVO_WORKER_IMAGE="$WORKER_IMAGE")

step=start-server
say "starting $CONTAINER (docker.sock mounted, KOVO_WORKER_IMAGE pinned)"
docker run -d --name "$CONTAINER" -p 127.0.0.1:8000:8000 "${server_args[@]}" \
  -e KOVO_DATA_DIR=/data "$KOVO_IMAGE" >/dev/null

health_code="$(wait_for_health 8000)"
step=http-checks
: > "$COOKIE_JAR"
read -r ui_unauth_code ui_code < <(ui_session_check "$CONTAINER" 8000 /data/bootstrap)
say "GET /health -> $health_code, unauthenticated GET / -> $ui_unauth_code, bootstrap-session GET / -> $ui_code"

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

step=bounded-scan
start_ts="$(date +%s)"
if [[ "$seed_ok" == "true" && "$health_code" == "200" ]]; then
  say "running bounded scan: budget \$$BUDGET_USD / $BUDGET_REQUESTS requests / ${DURATION_MIN}m"
  set +e
  docker exec -w /app "$CONTAINER" node --disable-proto=delete \
    --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000 \
    scripts/cli.ts scan --origin "$TARGET" --budget-usd "$BUDGET_USD" --budget-requests "$BUDGET_REQUESTS" \
    --timeout-sec "$(( DURATION_MIN * 60 ))" --fail-on critical --output-dir "$OUT_DIR" \
    > "$SMOKE_DIR/cli.log" 2>&1
  cli_exit=$?
  set -e
  run_id="$(docker exec "$CONTAINER" cat "$OUT_DIR/summary.json" 2>/dev/null | jq -r '.runId // empty' 2>/dev/null || true)"
  if [[ -n "$run_id" ]]; then
    scan="$(docker exec -w /app -e SMOKE_DATA_DIR="$DATA_DIR" -e SMOKE_RUN_ID="$run_id" "$CONTAINER" \
      node --input-type=module -e "$(cat "$SMOKE_DIR/summary.mjs")" 2>/dev/null | tail -n 1 || true)"
    jq -e 'type == "object"' >/dev/null 2>&1 <<<"$scan" || scan='{}'
  else
    # Only short [kovo]-prefixed diagnostics, never raw bodies.
    grep -E '^\[kovo\]' "$SMOKE_DIR/cli.log" | head -n 5 | cut -c1-200 | sed 's/^/[vm] cli: /' >&2 || true
  fi
fi
end_ts="$(date +%s)"

step=run-ui-check
# `kovo scan` keeps its run in its own data dir ($DATA_DIR = <output-dir>/data), held under an
# exclusive process lock while the scan runs, so the long-lived server on /data cannot render it.
# Once the CLI has exited, boot a short-lived run-view server (same image + args) on $DATA_DIR,
# repeat the bootstrap handshake into the existing cookie jar, and require the authenticated SSR
# run page GET /runs/<runId> to answer 200.
if [[ -n "$run_id" ]]; then
  if [[ "$run_id" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
    docker run -d --name "$VIEW_CONTAINER" -p "127.0.0.1:${VIEW_PORT}:8000" "${server_args[@]}" \
      -e KOVO_DATA_DIR="$DATA_DIR" "$KOVO_IMAGE" >/dev/null || true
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
  ((.workerCount // 0) >= 1 or (.workerContainersStarted // 0) >= 1) and (.workerImageHandshakeOk == true) and
  .errors.workerContainerCrashes == 0 and
  .errors.serverRestarts == 0 and .errors.serverState == "running" and .errors.fatalLogMarkers == 0
' >/dev/null <<<"$summary"
EOF
}

run_vm_smoke() {
  vm_ssh 'mkdir -p /tmp/kovo-smoke && cat > /tmp/kovo-smoke/driver.sh' < <(vm_driver_sh)
  vm_ssh 'cat > /tmp/kovo-smoke/seed.mjs' < <(seed_profile_js)
  vm_ssh 'cat > /tmp/kovo-smoke/summary.mjs' < <(summary_js)
  transfer_key

  local remote_cmd output rc=0
  remote_cmd="$(printf 'sudo env SMOKE_MODEL_NAME=%q SMOKE_MODEL_ENDPOINT=%q SMOKE_MODEL_ID=%q SMOKE_MODEL_PROTOCOL=%q bash /tmp/kovo-smoke/driver.sh %q %q %q %q %q %q' \
    "$MODEL_NAME" "$MODEL_ENDPOINT" "$MODEL_ID" "$MODEL_PROTOCOL" \
    "$KOVO_IMAGE" "$WORKER_IMAGE" "$TARGET" "$BUDGET_USD" "$DURATION_MIN" "$BUDGET_REQUESTS")"
  local overall_timeout=$(( DURATION_MIN * 60 + 1200 ))
  output="$(timeout --kill-after=30 "$overall_timeout" ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" "$remote_cmd")" || rc=$?

  local summary
  summary="$(printf '%s\n' "$output" | sed -n 's/^KOVO_SMOKE_SUMMARY=//p' | tail -n 1)"
  [[ -n "$summary" ]] || die "VM smoke produced no structured summary (driver exit $rc)."

  printf '\nRelease Smoke Scorecard (VM)\n'
  if command -v jq >/dev/null 2>&1; then
    jq . <<<"$summary"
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
