#!/usr/bin/env bash
# oss-dogfood-vm.sh — disposable KVM dogfood harness: audit a real open-source multi-tenant SaaS app
# with Kovo inside an isolated, ephemeral Ubuntu 24.04 VM (zero host package installs, zero host
# Docker pollution).
#
# Reuses the EXACT KVM architecture of scripts/release-smoke-vm.sh by sourcing it (its `main` is
# guarded): the same cache dir, the same SHA256-verified read-only (0444) Docker-ready golden base
# (same bake spec => same bake hash => same cached image), a disposable CoW overlay per run, an
# ephemeral SSH key, a secret-free cloud-init seed, and the same profile seeder + on-disk durable
# transcript audit. Only VM sizing, the plan, cleanup, and the in-VM driver are specific to dogfood.
#
# Inside the VM (all target traffic stays VM-internal; no target port is forwarded to the host):
#   1. Fetch the target source at --ref (shallow `git clone --depth 1`, or the GitHub tarball when
#      git is absent) into /work/repo, record commit_sha, then strip every `.git` (blind white-box:
#      Kovo never sees git history).
#   2. The target plugin writes a minimal pinned official Compose stack (local Postgres/Redis/...,
#      email+password auth, zero external OAuth) and boots it on 127.0.0.1:<TARGET_PORT> inside the VM.
#   3. The plugin seeds the 4-persona matrix: `anon` (unauthenticated, implicit), `org_a_owner`,
#      `org_a_member` (low-privilege member inside Org A: intra-tenant BFLA), and `org_b_owner`
#      (cross-tenant owner), plus one private seed object in Org A; credentials go ONLY to VM-local
#      0600 persona files. Plugins define `seed_four_personas` (preferred); legacy plugins that only
#      define `seed_two_org_personas` (user-a/user-b) still work: their files are canonicalized onto
#      org_a_owner/org_b_owner and the scorecard records `org_a_member` as degraded.
#   4. Kovo boots from the README compose topology (docker-proxy EXEC=0 + chromium-seccomp.json), the
#      OpenRouter profile is seeded from a key streamed over SSH stdin, and a bounded autonomous scan
#      runs against ONLY the VM-local target origin with /work/repo as the white-box source.
#   5. A secret-free JSON scorecard is exported to --out-dir (0600, outside any git working tree) and
#      the VM + workdir are destroyed on every exit path.
#
# Usage:
#   bash scripts/oss-dogfood-vm.sh --target <name> [--ref <tag|branch|sha>] [--personas 4|2] [--dry-run]
#                                  [--lead-market] [--matrix-sweep] [--policy-leads] [--browser-discovery]
#   bash scripts/oss-dogfood-vm.sh --list-targets | --check-prereqs
#   bash scripts/oss-dogfood-vm.sh --target <name> --host <alias> [...]   (delegate to a second lab box)
#
# Exit codes: 0 run completed + scorecard written (or --dry-run / --list-targets / --check-prereqs OK),
#             1 runtime/harness failure, 2 invalid arguments, 3 missing prerequisites.

set -euo pipefail
umask 077

OSS_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
OSS_REPO_ROOT="$(cd -- "$OSS_SCRIPT_DIR/.." && pwd -P)"
OSS_TARGETS_DIR="$OSS_SCRIPT_DIR/oss-dogfood/targets"

# Single authoritative KVM primitives (base image, golden-base bake/verify, seed ISO, prereqs,
# key discovery, VM wait, profile seeder, durable-transcript summary). Sourcing does not run main.
# shellcheck source=release-smoke-vm.sh
source "$OSS_SCRIPT_DIR/release-smoke-vm.sh"

readonly OSS_NAME="oss-dogfood-vm"
readonly OSS_VM_USER_HOST="oss-target"
readonly OSS_VM_DIR="/tmp/oss-dogfood"
readonly OSS_DEFAULT_KOVO_IMAGE="ghcr.io/kovo-sh/kovo:v0.0.6"
readonly OSS_DEFAULT_WORKER_IMAGE="ghcr.io/kovo-sh/kovo-worker:v0.0.6"
readonly OSS_IMAGE_RE='^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[0-9a-f]{64})?$|^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})$'
readonly OSS_REF_RE='^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$'
readonly OSS_TARGET_NAME_RE='^[a-z0-9][a-z0-9-]{0,39}$'
readonly OSS_PLUGIN_VARS=(TARGET_NAME TARGET_REPO_URL TARGET_STACK TARGET_SECURITY_URL TARGET_DEFAULT_REF TARGET_PORT
  TARGET_APP_SERVICE TARGET_TENANCY_MODEL TARGET_SEED_STRATEGY)
readonly OSS_PLUGIN_FUNCS=(start_target_in_vm wait_for_target_health seed_two_org_personas)
# Optional plugin contract: `seed_four_personas` writes org_a_owner.json, org_a_member.json, org_b_owner.json
# (anon needs no credential file). Plugins without it fall back to seed_two_org_personas (backward compatible).
readonly OSS_OPTIONAL_PLUGIN_FUNCS=(seed_four_personas)
# Persona matrix shared with benchmarks/advisory-replay/schema.ts PERSONA_MATRIX.
readonly OSS_PERSONA_MATRIX=(anon org_a_owner org_a_member org_b_owner)
readonly OSS_AUTH_PERSONAS=(org_a_owner org_a_member org_b_owner)
# v10 Phase 2 engine flags (all default-ON in the product since cf62a8cf; `NAME=0` opts out at the product level).
# The switches below only pin an explicit NAME=1; only these exact NAME=1 assignments are ever forwarded into
# the scan's `docker exec` environment; the driver re-validates them against the same allowlist.
readonly OSS_FEATURE_FLAG_ALLOWLIST=(KOVO_V10_LEAD_MARKET KOVO_V10_MATRIX_SWEEP KOVO_V9_BROWSER_DISCOVERY KOVO_V10_POLICY_LEADS)

OSS_TARGET=""
OSS_REF=""
OSS_KOVO_IMAGE="$OSS_DEFAULT_KOVO_IMAGE"
OSS_WORKER_IMAGE="$OSS_DEFAULT_WORKER_IMAGE"
OSS_LOCAL_TARBALL=""
OSS_SOURCE_REPO="kovo-sh/kovo"
OSS_COMPOSE_REF=""
OSS_BUDGET_USD="5.00"
OSS_DURATION_MIN="25"
OSS_BUDGET_REQUESTS="10000"
OSS_MODEL_ID="$MODEL_ID"
OSS_OUT_DIR=""
OSS_RAM_MB=12288
OSS_CPUS=8
OSS_DISK_GB=40
OSS_LIST_TARGETS=0
OSS_PERSONAS=4
OSS_LEAD_MARKET=0
OSS_MATRIX_SWEEP=0
OSS_POLICY_LEADS=0
OSS_BROWSER_DISCOVERY=0
# Model-profile seeding: multi-profile (host failover chain) | single-openrouter (legacy). See oss_resolve_profile_seed_mode.
OSS_PROFILE_SEED_MODE=""
OSS_PROFILES_DATA_DIR=""
OSS_PROFILES_BUNDLE=""
OSS_PROFILE_MANIFEST_JSON=""
OSS_PROFILE_SOURCE=""
OSS_SINGLE_OPENROUTER=0
OSS_MODEL_EXPLICIT=0
OSS_PLUGIN_DEFINED_FUNCS=()
OSS_UTC_TS=""
OSS_COMPOSE_BASE_URL=""
OSS_STARTED=$SECONDS
OSS_STEP="init"
OSS_SCORECARD_JSON=""
OSS_RUN_RC=1

# Override the sourced logger so every line is attributed to this harness.
log() { printf '[%s] %s\n' "$OSS_NAME" "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: bash scripts/oss-dogfood-vm.sh --target <name> [options]
       bash scripts/oss-dogfood-vm.sh --list-targets
       bash scripts/oss-dogfood-vm.sh --check-prereqs

Disposable KVM dogfood harness: audit a real OSS multi-tenant SaaS app with Kovo inside an ephemeral
Ubuntu 24.04 VM booted from the cached read-only (0444) Docker-ready golden base (CoW overlay).

Target:
  --target <name>          Target plugin (scripts/oss-dogfood/targets/<name>.sh)
  --list-targets           List available target plugins and exit
  --ref <tag|branch|sha>   Target source ref (default: the plugin's TARGET_DEFAULT_REF, latest stable)
  --personas <4|2>         Persona matrix (default: 4 = anon + org_a_owner + org_a_member + org_b_owner via the
                           plugin's seed_four_personas, falling back to the legacy two-owner seeder when absent;
                           2 = legacy two-owner matrix only)

Kovo:
  --kovo-image <image>     Kovo server image (default: ghcr.io/kovo-sh/kovo:v0.0.6)
  --worker-image <image>   Kovo worker image (default: ghcr.io/kovo-sh/kovo-worker:v0.0.6)
  --local-tarball <path>   `docker save` tarball holding --kovo-image + --worker-image; streamed over SSH
                           into `docker load` (no registry pull). Compose files come from this checkout.
  --source-repo <o/r>      GitHub repo for docker-compose.yml + docker/chromium-seccomp.json (default: kovo-sh/kovo)
  --compose-ref <ref>      Ref for those compose files (default: the --kovo-image tag)

Scan:
  --budget-usd <n>         Max LLM spend, 0 < n <= 25 (default: 5.00)
  --duration-min <n>       Max scan duration in minutes, 1-180 (default: 25)
  --budget-requests <n>    Max brokered requests, 1-50000 (default: 10000)
  --model <id>             OpenRouter model id (default: deepseek/deepseek-v4.1-flash-1017); single-openrouter mode only
                           (passing it selects that mode)

v10 Phase 2 engine flags (all default-ON in the product; setting NAME=0 opts out there. These switches
only pin an explicit NAME=1, forwarded only into the scan's environment):
  --lead-market            KOVO_V10_LEAD_MARKET=1 (SpendController lead market)
  --matrix-sweep           KOVO_V10_MATRIX_SWEEP=1 (authorization matrix sweep)
  --policy-leads           KOVO_V10_POLICY_LEADS=1 (whole-app RBAC/policy lead extractor)
  --browser-discovery      KOVO_V9_BROWSER_DISCOVERY=1 (Option 7 browser SPA discovery)
  --key-file <path>        Owner-only (0600) OpenRouter key file. Default: $KOVO_OPENROUTER_KEY_FILE, else the
                           enabled OpenRouter profile credential in $KOVO_DATA_DIR (~/guardian-data)/credentials/.
                           The value is never printed, never on argv, never in cloud-init. Passing it (or setting
                           $KOVO_OPENROUTER_KEY_FILE) selects single-openrouter mode.

Model-profile seeding (profileSeedMode):
  multi-profile            DEFAULT when $KOVO_DATA_DIR/kovo.sqlite holds >= 1 enabled model profile whose credential
                           ($KOVO_DATA_DIR/credentials/<credential_id>) is a readable owner-only file: every enabled
                           profile is seeded in the host's failover order (priority DESC, updated_at DESC) through
                           Kovo's saveModelProfile. The secrets travel as one JSON bundle over SSH stdin into a 0600
                           VM temp file, piped via docker exec -i stdin, then shredded; only names/priorities are logged.
  --profiles-from-data-dir <dir>
                           Force multi-profile seeding from <dir> (fails when it has no usable enabled profile).
  --single-openrouter      Force the legacy single OpenRouter profile (also implied by --key-file / --model).
  --profiles-bundle <path> Internal (remote-lab-exec.sh): pre-built owner-only (0600) bundle file.

Output / VM:
  --out-dir <dir>          Scorecard dir (default: ~/.config/kovo/oss-audit/<target>/<utc-ts>), created 0700;
                           must be OUTSIDE any git working tree (audit results never land in a repo).
  --ram-mb <n>             VM RAM in MiB, 4096-65536 (default: 12288)
  --cpus <n>               VM vCPUs, 2-32 (default: 8)
  --disk-gb <n>            Overlay disk size in GiB, 20-200 (default: 40)
  --rebuild-base           Discard and re-bake the cached read-only Docker-ready base image.
  --dry-run                Print the redacted plan + isolation invariants; no VM, no keys, no out-dir.
  --check-prereqs          Check /dev/kvm, QEMU, SSH, and a seed-ISO builder; print install hints.
  -h, --help               Show this help.

Remote lab box (docs/remote-lab-box.md):
  --host <alias>           Delegate the whole run to a second Linux lab box over SSH via
                           scripts/remote-lab-exec.sh --run-oss: HEAD synced as a git bundle, the key streamed over
                           SSH stdin into a remote 0600 ephemeral file, ONLY scorecard.json pulled back to --out-dir.
                           --dry-run prints its JSON plan; --check-prereqs becomes the remote --check;
                           --key-file / --out-dir stay local; --local-tarball is not supported. Multi-profile
                           seeding streams the bundle the same way (remote 0600 ephemeral file, trap-removed).
                           Without --host the run is fully local (unchanged).
EOF
}

# ---------------------------------------------------------------------------------------------
# Target plugins
# ---------------------------------------------------------------------------------------------

list_targets() {
  local f name
  for f in "$OSS_TARGETS_DIR"/*.sh; do
    [[ -f "$f" ]] || continue
    name="$(basename -- "$f" .sh)"
    [[ "$name" =~ $OSS_TARGET_NAME_RE ]] || continue
    # Each plugin is sourced in a subshell so listing never leaks plugin state.
    ( source "$f" && printf '%-12s %-60s %s\n' "$TARGET_NAME" "$TARGET_STACK" "$TARGET_DEFAULT_REF" )
  done
}

load_target_plugin() {
  [[ "$OSS_TARGET" =~ $OSS_TARGET_NAME_RE ]] || usage_error "Invalid --target '$OSS_TARGET' (expected [a-z0-9-])."
  local plugin="$OSS_TARGETS_DIR/$OSS_TARGET.sh"
  [[ -f "$plugin" && ! -L "$plugin" ]] \
    || usage_error "Unknown --target '$OSS_TARGET'. Available: $(list_targets | awk '{print $1}' | paste -sd, -)"
  local before after
  before="$(declare -F | awk '{print $3}' | sort)"
  # shellcheck source=/dev/null
  source "$plugin"
  after="$(declare -F | awk '{print $3}' | sort)"
  # Every function the plugin defines (public contract + private helpers) is shipped into the VM.
  mapfile -t OSS_PLUGIN_DEFINED_FUNCS < <(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | sed '/^$/d')
  local v f
  for v in "${OSS_PLUGIN_VARS[@]}"; do
    [[ -n "${!v-}" ]] || die "Target plugin '$OSS_TARGET' does not define $v."
  done
  for f in "${OSS_PLUGIN_FUNCS[@]}"; do
    declare -F "$f" >/dev/null || die "Target plugin '$OSS_TARGET' does not define $f()."
  done
  [[ "$TARGET_NAME" == "$OSS_TARGET" ]] || die "Plugin TARGET_NAME '$TARGET_NAME' does not match file name '$OSS_TARGET'."
  [[ "$TARGET_REPO_URL" =~ ^https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+\.git$ ]] \
    || die "Plugin TARGET_REPO_URL must be an https://github.com/<owner>/<repo>.git URL."
  [[ "$TARGET_PORT" =~ ^[0-9]{2,5}$ ]] && (( TARGET_PORT >= 1024 && TARGET_PORT <= 65535 && TARGET_PORT != 8000 )) \
    || die "Plugin TARGET_PORT must be 1024-65535 and must not collide with Kovo's 8000."
}

# ---------------------------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------------------------

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --target) need_value "$1" "${2-}"; OSS_TARGET="$2"; shift 2 ;;
      --list-targets) OSS_LIST_TARGETS=1; shift ;;
      --ref) need_value "$1" "${2-}"; OSS_REF="$2"; shift 2 ;;
      --personas) need_value "$1" "${2-}"; OSS_PERSONAS="$2"; shift 2 ;;
      --kovo-image) need_value "$1" "${2-}"; OSS_KOVO_IMAGE="$2"; shift 2 ;;
      --worker-image) need_value "$1" "${2-}"; OSS_WORKER_IMAGE="$2"; shift 2 ;;
      --local-tarball) need_value "$1" "${2-}"; OSS_LOCAL_TARBALL="$2"; shift 2 ;;
      --source-repo) need_value "$1" "${2-}"; OSS_SOURCE_REPO="$2"; shift 2 ;;
      --compose-ref) need_value "$1" "${2-}"; OSS_COMPOSE_REF="$2"; shift 2 ;;
      --budget-usd) need_value "$1" "${2-}"; OSS_BUDGET_USD="$2"; shift 2 ;;
      --duration-min) need_value "$1" "${2-}"; OSS_DURATION_MIN="$2"; shift 2 ;;
      --budget-requests) need_value "$1" "${2-}"; OSS_BUDGET_REQUESTS="$2"; shift 2 ;;
      --model) need_value "$1" "${2-}"; OSS_MODEL_ID="$2"; OSS_MODEL_EXPLICIT=1; shift 2 ;;
      --profiles-from-data-dir) need_value "$1" "${2-}"; OSS_PROFILES_DATA_DIR="$2"; shift 2 ;;
      --profiles-bundle) need_value "$1" "${2-}"; OSS_PROFILES_BUNDLE="$2"; shift 2 ;;
      --single-openrouter) OSS_SINGLE_OPENROUTER=1; shift ;;
      --lead-market) OSS_LEAD_MARKET=1; shift ;;
      --matrix-sweep) OSS_MATRIX_SWEEP=1; shift ;;
      --policy-leads) OSS_POLICY_LEADS=1; shift ;;
      --browser-discovery) OSS_BROWSER_DISCOVERY=1; shift ;;
      --key-file) need_value "$1" "${2-}"; KEY_FILE="$2"; shift 2 ;;
      --out-dir) need_value "$1" "${2-}"; OSS_OUT_DIR="$2"; shift 2 ;;
      --ram-mb) need_value "$1" "${2-}"; OSS_RAM_MB="$2"; shift 2 ;;
      --cpus) need_value "$1" "${2-}"; OSS_CPUS="$2"; shift 2 ;;
      --disk-gb) need_value "$1" "${2-}"; OSS_DISK_GB="$2"; shift 2 ;;
      --rebuild-base) REBUILD_BASE=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --check-prereqs) CHECK_PREREQS_ONLY=1; shift ;;
      --host) need_value "$1" "${2-}"; shift 2 ;;  # only reached with --help / --list-targets (handled locally)
      -h|--help) usage; exit 0 ;;
      *) usage_error "Unknown argument: $1" ;;
    esac
  done
}

# Space-separated NAME=1 engine flag pins for the scan (empty when no switch is passed; the product then applies
# its own defaults, which are default-ON for all four v10 Phase 2 flags).
oss_feature_flags() {
  local -a flags=()
  [[ "$OSS_LEAD_MARKET" -eq 1 ]] && flags+=(KOVO_V10_LEAD_MARKET=1)
  [[ "$OSS_MATRIX_SWEEP" -eq 1 ]] && flags+=(KOVO_V10_MATRIX_SWEEP=1)
  [[ "$OSS_BROWSER_DISCOVERY" -eq 1 ]] && flags+=(KOVO_V9_BROWSER_DISCOVERY=1)
  [[ "$OSS_POLICY_LEADS" -eq 1 ]] && flags+=(KOVO_V10_POLICY_LEADS=1)
  printf '%s' "${flags[*]}"
}

# Nearest existing ancestor of a (possibly not-yet-created) absolute path.
nearest_existing_dir() {
  local p="$1"
  while [[ ! -d "$p" ]]; do p="$(dirname -- "$p")"; done
  printf '%s\n' "$p"
}

# Audit results (possibly private, unpatched findings) must never land inside a git working tree.
assert_out_dir_outside_git() {
  local dir="$1" anchor top
  case "$dir/" in
    "$OSS_REPO_ROOT"/*) usage_error "--out-dir '$dir' is inside this repository; audit results must stay outside any git working tree." ;;
  esac
  anchor="$(nearest_existing_dir "$dir")"
  if top="$(git -C "$anchor" rev-parse --show-toplevel 2>/dev/null)" && [[ -n "$top" ]]; then
    usage_error "--out-dir '$dir' is inside the git working tree '$top'; audit results must stay outside any git working tree."
  fi
}

validate_args() {
  if [[ "$OSS_LIST_TARGETS" -eq 1 || ( "$CHECK_PREREQS_ONLY" -eq 1 && -z "$OSS_TARGET" ) ]]; then
    return 0
  fi
  [[ -n "$OSS_TARGET" ]] || usage_error "--target is required (see --list-targets)."
  load_target_plugin
  [[ -n "$OSS_REF" ]] || OSS_REF="$TARGET_DEFAULT_REF"
  [[ "$OSS_REF" =~ $OSS_REF_RE && "$OSS_REF" != *..* && "$OSS_REF" != */ ]] || usage_error "Invalid --ref '$OSS_REF'."
  [[ "$OSS_KOVO_IMAGE" =~ $OSS_IMAGE_RE ]] || usage_error "Invalid --kovo-image '$OSS_KOVO_IMAGE'."
  [[ "$OSS_WORKER_IMAGE" =~ $OSS_IMAGE_RE ]] || usage_error "Invalid --worker-image '$OSS_WORKER_IMAGE'."
  if [[ -n "$OSS_LOCAL_TARBALL" ]]; then
    [[ "$OSS_LOCAL_TARBALL" != *$'\n'* && -f "$OSS_LOCAL_TARBALL" && -r "$OSS_LOCAL_TARBALL" ]] \
      || usage_error "--local-tarball must be a readable docker-save tarball."
  fi
  [[ "$OSS_SOURCE_REPO" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$ && "$OSS_SOURCE_REPO" != *..* ]] \
    || usage_error "Invalid --source-repo '$OSS_SOURCE_REPO' (expected <owner>/<repo>)."
  if [[ -z "$OSS_COMPOSE_REF" ]]; then
    # Compose files are fetched at the Kovo image tag (README topology of that release).
    local image_ref="${OSS_KOVO_IMAGE%@*}" last_component
    last_component="${image_ref##*/}"
    if [[ "$last_component" == *:* ]]; then OSS_COMPOSE_REF="${last_component##*:}"; else OSS_COMPOSE_REF="main"; fi
  fi
  [[ "$OSS_COMPOSE_REF" =~ $OSS_REF_RE && "$OSS_COMPOSE_REF" != *..* ]] || usage_error "Invalid --compose-ref '$OSS_COMPOSE_REF'."
  if [[ -n "$OSS_LOCAL_TARBALL" ]]; then
    OSS_COMPOSE_BASE_URL="local"
  else
    OSS_COMPOSE_BASE_URL="https://raw.githubusercontent.com/${OSS_SOURCE_REPO}/${OSS_COMPOSE_REF}"
  fi
  [[ "$OSS_BUDGET_USD" =~ ^[0-9]+(\.[0-9]{1,4})?$ ]] || usage_error "Invalid --budget-usd '$OSS_BUDGET_USD'."
  [[ "$OSS_PERSONAS" == 4 || "$OSS_PERSONAS" == 2 ]] || usage_error "--personas must be 4 or 2."
  awk -v b="$OSS_BUDGET_USD" 'BEGIN { exit !(b > 0 && b <= 25) }' || usage_error "--budget-usd must be > 0 and <= 25."
  [[ "$OSS_DURATION_MIN" =~ ^[0-9]+$ ]] && (( OSS_DURATION_MIN >= 1 && OSS_DURATION_MIN <= 180 )) \
    || usage_error "--duration-min must be an integer between 1 and 180."
  [[ "$OSS_BUDGET_REQUESTS" =~ ^[0-9]+$ ]] && (( OSS_BUDGET_REQUESTS >= 1 && OSS_BUDGET_REQUESTS <= 50000 )) \
    || usage_error "--budget-requests must be an integer between 1 and 50000."
  [[ "$OSS_MODEL_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*/[A-Za-z0-9._:-]{1,120}$ ]] || usage_error "Invalid --model '$OSS_MODEL_ID'."
  [[ "$OSS_RAM_MB" =~ ^[0-9]+$ ]] && (( OSS_RAM_MB >= 4096 && OSS_RAM_MB <= 65536 )) \
    || usage_error "--ram-mb must be an integer between 4096 and 65536."
  [[ "$OSS_CPUS" =~ ^[0-9]+$ ]] && (( OSS_CPUS >= 2 && OSS_CPUS <= 32 )) || usage_error "--cpus must be an integer between 2 and 32."
  [[ "$OSS_DISK_GB" =~ ^[0-9]+$ ]] && (( OSS_DISK_GB >= 20 && OSS_DISK_GB <= 200 )) \
    || usage_error "--disk-gb must be an integer between 20 and 200."
  if [[ -n "$KEY_FILE" && "$KEY_FILE" == *$'\n'* ]]; then usage_error "Invalid --key-file path."; fi
  if [[ -z "$KEY_FILE" && -n "${KOVO_OPENROUTER_KEY_FILE:-}" ]]; then
    [[ "$KOVO_OPENROUTER_KEY_FILE" != *$'\n'* ]] || usage_error "Invalid KOVO_OPENROUTER_KEY_FILE path."
    KEY_FILE="$KOVO_OPENROUTER_KEY_FILE"
  fi
  oss_resolve_profile_seed_mode
  OSS_UTC_TS="$(date -u +%Y%m%dT%H%M%SZ)"
  [[ -n "$OSS_OUT_DIR" ]] || OSS_OUT_DIR="$HOME/.config/kovo/oss-audit/$OSS_TARGET/$OSS_UTC_TS"
  [[ "$OSS_OUT_DIR" != *$'\n'* ]] || usage_error "Invalid --out-dir."
  OSS_OUT_DIR="$(realpath -m -- "$OSS_OUT_DIR")"
  assert_out_dir_outside_git "$OSS_OUT_DIR"
}

# ---------------------------------------------------------------------------------------------
# Plan (redacted)
# ---------------------------------------------------------------------------------------------

print_plan() {
  local key_desc base_desc hash="" images_desc persona_desc persona_args_desc feature_flags feature_desc
  local model_line key_line secret_invariant profile_step
  feature_flags="$(oss_feature_flags)"
  feature_desc="${feature_flags:-default-ON (KOVO_V10_LEAD_MARKET, KOVO_V10_MATRIX_SWEEP, KOVO_V10_POLICY_LEADS, KOVO_V9_BROWSER_DISCOVERY; set =0 to opt out)}"
  if [[ "$OSS_PERSONAS" == 4 ]] && declare -F seed_four_personas >/dev/null; then
    persona_desc="4-persona matrix (${OSS_PERSONA_MATRIX[*]}) via seed_four_personas"
  elif [[ "$OSS_PERSONAS" == 4 ]]; then
    persona_desc="4-persona matrix requested; plugin lacks seed_four_personas -> legacy seed_two_org_personas (org_a_member degraded)"
  else
    persona_desc="legacy 2-persona matrix (anon org_a_owner org_b_owner) via seed_two_org_personas"
  fi
  persona_args_desc="--persona org_a_owner:<0600> --persona org_a_member:<0600> --persona org_b_owner:<0600>"
  [[ "$OSS_PERSONAS" == 2 ]] && persona_args_desc="--persona org_a_owner:<0600> --persona org_b_owner:<0600>"
  if [[ -n "$KEY_FILE" ]]; then
    key_desc="$KEY_FILE (value redacted; never read in dry-run)"
  else
    key_desc="auto-discover at run time: enabled OpenRouter profile credential in $KOVO_HOST_DATA_DIR/credentials/ (value redacted)"
  fi
  if [[ "$OSS_PROFILE_SEED_MODE" == multi-profile ]]; then
    model_line="per profile (host failover chain; --model applies to single-openrouter mode only)"
    if [[ -n "$OSS_PROFILES_BUNDLE" ]]; then
      key_line="model profiles:   pre-built bundle $OSS_PROFILES_BUNDLE (owner-only; values redacted; never read in dry-run)"
    else
      key_line="model profiles:   $(oss_profile_chain_desc)
  profile source:   $OSS_PROFILE_SOURCE (credentials access-checked only; values redacted; never read in dry-run)"
    fi
    secret_invariant="model-profile bundle: every enabled profile + its secret serialized in memory on the host, streamed over
    SSH stdin into a 0600 VM temp file ($OSS_VM_DIR/profiles.bundle.json), piped via docker exec -i stdin into
    saveModelProfile (one profile at a time, priority DESC), then shredded (trap) and destroyed with the overlay;
    never on argv, never in env, never in cloud-init, never logged (names + priorities only)."
    profile_step="seed every enabled model profile (priority DESC) via stdin, shred the VM bundle file."
  else
    model_line="OpenRouter $OSS_MODEL_ID ($MODEL_PROTOCOL @ $MODEL_ENDPOINT)"
    key_line="openrouter key:   $key_desc"
    secret_invariant="openrouter key: streamed over SSH stdin into a 0600 VM temp file, piped via docker exec -i stdin into the
    profile seeder, then shredded; never on argv, never in cloud-init, never logged."
    profile_step="seed the model profile via stdin, shred the VM key file."
  fi
  hash="$(docker_base_bake_hash "$(base_image_sha256)" 2>/dev/null || true)"
  if [[ -n "$hash" ]]; then
    base_desc="$(docker_base_path "$hash")"
    if [[ -f "$base_desc" ]]; then base_desc+=" (cached; SHA256 + 0444 re-verified at run time)"; else base_desc+=" (one-time bake on next run)"; fi
  else
    base_desc="$CACHE_DIR/$DOCKER_BASE_PREFIX-<bakeHash>.qcow2 (bakeHash resolved after the upstream image is verified)"
  fi
  if [[ -n "$OSS_LOCAL_TARBALL" ]]; then
    images_desc="docker load from --local-tarball $OSS_LOCAL_TARBALL (streamed over SSH stdin); compose files from this checkout"
  else
    images_desc="docker pull; compose source $OSS_COMPOSE_BASE_URL/{docker-compose.yml,docker/chromium-seccomp.json}"
  fi
  cat <<EOF
OSS dogfood plan (redacted):
  target:           $TARGET_NAME ($TARGET_STACK)
  repo:             $TARGET_REPO_URL @ $OSS_REF (default ref: $TARGET_DEFAULT_REF)
  security policy:  $TARGET_SECURITY_URL
  tenancy model:    $TARGET_TENANCY_MODEL
  persona seeding:  $TARGET_SEED_STRATEGY
  persona matrix:   $persona_desc
  target origin:    http://$OSS_VM_USER_HOST:$TARGET_PORT (VM-internal only; never forwarded to the host)
  kovo image:       $OSS_KOVO_IMAGE
  worker image:     $OSS_WORKER_IMAGE
  images:           $images_desc
  profileSeedMode:  "$OSS_PROFILE_SEED_MODE"
  model:            $model_line
  $key_line
  budget:           \$$OSS_BUDGET_USD USD, $OSS_BUDGET_REQUESTS requests, ${OSS_DURATION_MIN} min
  feature flags:    $feature_desc
  vm:               -enable-kvm -m $OSS_RAM_MB -smp $OSS_CPUS, overlay ${OSS_DISK_GB}G
  docker-ready base: $base_desc
  out dir:          $OSS_OUT_DIR (created 0700 at run time; scorecard.json 0600; outside any git working tree)
  vm workdir:       $(vm_tmp_root)/kovo-oss-dogfood.XXXXXXXX (mktemp 0700 at run time; honours \$TMPDIR)
Isolation invariants:
  - golden base: read-only (0444), SHA256-verified, shared with release-smoke-vm.sh; every run writes ONLY to a
    disposable CoW overlay (qemu-img create -f qcow2 -F qcow2 -b <0444 base>) in an ephemeral mktemp workdir.
  - cloud-init seed: ephemeral SSH public key ONLY (ZERO API keys, ZERO persona credentials).
  - $secret_invariant
  - target: shallow clone (git clone --depth 1) at the ref, commit_sha recorded, then every .git removed from
    /work/repo (blind white-box: no git history); mounted read-only into Kovo.
  - personas: anon (no credential) + org_a_owner / org_a_member (Org A) + org_b_owner (Org B) credentials only in
    VM-local 0600 files; never echoed to host logs. Legacy two-org seeders (user-a (Org A) + user-b (Org B))
    are canonicalized onto org_a_owner / org_b_owner.
  - scope: Kovo's only origin is http://$OSS_VM_USER_HOST:$TARGET_PORT (local-lab); no target port forwarded to the host.
  - kovo: README compose topology (docker-proxy EXEC: "0", no docker.sock on kovo, chromium-seccomp.json).
  - teardown: trap cleanup EXIT INT TERM -> SIGTERM/SIGKILL QEMU, rm -rf workdir (overlay disk, seed ISO,
    ephemeral SSH key, VM-side OpenRouter key / model-profile bundle file) -> scorecard teardown: vm=destroyed workdir=removed.
Steps:
  1. Verify/bake the Docker-ready golden base (no host package installs, no host Docker).
  2. Boot the VM from a CoW overlay; wait for SSH, cloud-init, Docker.
  3. Fetch $TARGET_REPO_URL @ $OSS_REF -> /work/repo, record commit_sha, strip .git.
  4. start_target_in_vm (pinned official compose) -> wait_for_target_health -> seed_four_personas
     (fallback: seed_two_org_personas).
  5. Boot Kovo (docker-proxy EXEC=0), $profile_step
  6. ${feature_flags:+$feature_flags }kovo scan --local-lab --origin http://$OSS_VM_USER_HOST:$TARGET_PORT --repo /work/repo
       $persona_args_desc --budget-usd $OSS_BUDGET_USD
       --budget-requests $OSS_BUDGET_REQUESTS --timeout-sec $(( OSS_DURATION_MIN * 60 ))
  7. Export scorecard.json: target, ref, commit_sha, elapsed_s, spend_usd, status, phase0_completed,
     endpoints_count, static_routes_count, wb_hypotheses_count (v9 wb_plan/completed events, legacy fallback),
     wb_mode, wave2_turns, v9_tool_counts, verify_reject_counts (verify rejection enum codes only),
     verify_outcomes, matrix_sweep, matrix_sweep_details (integer counters only),
     top_rejected_attempts (<= 20 x {tool, oracle, method, pathTemplate, opId, failedStage, reasonCode, count}; structural
     metadata only — :id path templates, no query values, bodies, headers, cookies, or reason text; composite
     rejections keep the exact CompositeFailureStage enum in failedStage and reasonCode composite_stage_rejected:<stage>),
     spend_stop_reason (SpendController stop / engine termination enum only),
     feature_flags, confirmed_findings[id, severity, cwe, title, endpoint, oracle, has_replay_spec],
     durable_transcript_turns, persona_matrix, model_profile_seed (mode + seeded/failed names and priorities only),
     errors, teardown (no cookies, no keys, no reason text).
  8. Destroy the VM.
EOF
}

# ---------------------------------------------------------------------------------------------
# Cleanup (guaranteed on every exit path) + scorecard export
# ---------------------------------------------------------------------------------------------

# Host-side defense in depth for the VM's forensic projections: top_rejected_attempts keeps <= 20 entries of
# allowlisted ([A-Za-z0-9_.:/\- ] only, <= 80 chars; any other character, a token-like value, or an ALL-CAPS marker word in an identifier/path slot -> null) structural metadata + an integer count;
# matrix_sweep_details keeps only non-negative integer counters; spend_stop_reason keeps only its fixed stop/termination
# enum. Anything else is dropped.
OSS_FORENSICS_JQ='def fmeta: if type == "string" then (ltrimstr(" ") | rtrimstr(" ")) as $t
    | if ($t | length) == 0 or ($t | length) > 80 or ($t | test("[^A-Za-z0-9_.:/ -]")) or ($t | test("kovo[-_](canary|tc)[-_]"; "i"))
        or ([$t | splits("[^A-Za-z0-9]+") | select(length >= 32 or (length >= 16 and test("[0-9]")) or test("^[0-9a-fA-F]{12,}$"))] | length > 0)
      then null else $t end
  else null end;
def fident: fmeta | if type == "string" and ([splits("[^A-Za-z0-9]+") | select(length >= 4 and test("[A-Z]") and (test("[a-z]") | not))] | length > 0) then null else . end;
def fcount: if type == "number" and . >= 0 and . < 1e12 then floor else null end;
.top_rejected_attempts = ((.top_rejected_attempts // []) | if type == "array" then [.[:20][] | select(type == "object")
    | {tool: (.tool | fident), oracle: (.oracle | fident), method: (.method | fmeta), pathTemplate: (.pathTemplate | fident),
       opId: (.opId | fident), failedStage: (.failedStage | fident), reasonCode: (.reasonCode | fident), count: ((.count | fcount) // 0)}]
  else [] end)
| .matrix_sweep_details = ((.matrix_sweep_details // null) | if type == "object" then
    {confirmedCount: (.confirmedCount | fcount), seededObjectsCount: (.seededObjectsCount | fcount),
     enrichedRoutesCount: (.enrichedRoutesCount | fcount), slotsPlanned: (.slotsPlanned | fcount),
     slotsExecuted: (.slotsExecuted | fcount), anomaliesFound: (.anomaliesFound | fcount)}
  else null end)
| .spend_stop_reason = ((.spend_stop_reason // null) | if type == "string" and test("^(deadline_reached|request_budget_reached|budget_exhausted|spend_target_reached|frontier_provably_empty|completed|timed_out|aborted|failed)$")
    then . else null end)'

# Writes the secret-free scorecard (0600) into the 0700 out dir, stamping the teardown result.
write_scorecard() {
  local vm_state="$1" dir_state="$2" json="$OSS_SCORECARD_JSON"
  [[ -n "$OSS_OUT_DIR" && -d "$OSS_OUT_DIR" ]] || return 0
  command -v jq >/dev/null 2>&1 || return 0
  if [[ -z "$json" ]] || ! jq -e 'type == "object"' >/dev/null 2>&1 <<<"$json"; then
    json="$(jq -cn --arg target "$OSS_TARGET" --arg ref "$OSS_REF" --arg step "$OSS_STEP" \
      '{target: $target, ref: $ref, commit_sha: null, status: "harness_error", errors: {harness: ("failed at step " + $step)}}')"
  fi
  local tmp="$OSS_OUT_DIR/.scorecard.json.part"
  jq --arg vm "$vm_state" --arg wd "$dir_state" --argjson elapsed "$(( SECONDS - OSS_STARTED ))" \
    "$OSS_FORENSICS_JQ"' | . + {elapsed_s: (.elapsed_s // $elapsed), teardown: {vm: $vm, workdir: $wd, summary: ("teardown: vm=" + $vm + " workdir=" + $wd)}}' \
    <<<"$json" > "$tmp" && chmod 600 -- "$tmp" && mv -f -- "$tmp" "$OSS_OUT_DIR/scorecard.json"
  log "scorecard: $OSS_OUT_DIR/scorecard.json (0600, secret-free)"
}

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
    rm -rf -- "$BAKE_DIR"
    log "teardown: bake workdir $([[ -e "$BAKE_DIR" ]] && echo 'STILL PRESENT' || echo removed) (partial Docker-ready base discarded)"
  fi
  local vm_state="destroyed" dir_state="removed"
  if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then vm_state="STILL_RUNNING"; fi
  if [[ -n "$WORKDIR" && -e "$WORKDIR" ]]; then dir_state="STILL_PRESENT"; fi
  if [[ -n "$WORKDIR" ]]; then
    log "teardown: vm=$vm_state workdir=$dir_state (overlay disk, seed ISO, ephemeral SSH key, VM-side OpenRouter key file)"
  fi
  write_scorecard "$vm_state" "$dir_state"
  if [[ "$vm_state" != "destroyed" || "$dir_state" != "removed" ]] && [[ "$rc" -eq 0 ]]; then rc=1; fi
  exit "$rc"
}

install_traps() {
  trap 'cleanup' EXIT
  trap 'cleanup 130' INT
  trap 'cleanup 143' TERM
}

# ---------------------------------------------------------------------------------------------
# VM lifecycle (dogfood sizing; everything else comes from release-smoke-vm.sh)
# ---------------------------------------------------------------------------------------------

prepare_out_dir() {
  mkdir -p -- "$OSS_OUT_DIR"
  chmod 700 -- "$OSS_OUT_DIR"
  # The oss-audit root also stays owner-only so sibling runs never widen access.
  local root="$HOME/.config/kovo/oss-audit"
  if [[ "$OSS_OUT_DIR/" == "$root"/* ]]; then chmod 700 -- "$root" "$(dirname -- "$OSS_OUT_DIR")" 2>/dev/null || true; fi
  [[ "$(stat -c '%a' -- "$OSS_OUT_DIR")" == "700" ]] || die "--out-dir must be mode 0700."
}

build_seed_iso() {
  local seed_dir="$WORKDIR/seed" pubkey
  mkdir -p -- "$seed_dir"
  pubkey="$(cat -- "$WORKDIR/id_ed25519.pub")"
  # Secret-free cloud-init: only the ephemeral SSH public key. Docker is pre-baked in the golden base.
  cat > "$seed_dir/user-data" <<EOF
#cloud-config
hostname: kovo-oss-dogfood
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
package_update: false
package_upgrade: false
EOF
  printf 'instance-id: kovo-oss-dogfood-%s\nlocal-hostname: kovo-oss-dogfood\n' "$(date +%s)" > "$seed_dir/meta-data"
  make_seed_iso "$seed_dir" "$WORKDIR/seed.iso"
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
  WORKDIR="$(mktemp -d "$root/kovo-oss-dogfood.XXXXXXXX")"
  chmod 700 -- "$WORKDIR"
}

boot_vm() {
  make_vm_workdir
  log "workdir: $WORKDIR"
  ssh-keygen -q -t ed25519 -N '' -C "kovo-oss-dogfood-ephemeral" -f "$WORKDIR/id_ed25519" >/dev/null
  build_seed_iso
  # Disposable CoW overlay: the read-only (0444) golden base is never written by a dogfood run.
  qemu-img create -q -f qcow2 -F qcow2 -b "$BOOT_BASE_IMG" "$WORKDIR/overlay.qcow2" "${OSS_DISK_GB}G"
  SSH_PORT="$(pick_free_port)"
  [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "Could not allocate a localhost SSH port."
  SSH_OPTS=(
    -i "$WORKDIR/id_ed25519" -p "$SSH_PORT"
    -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$WORKDIR/known_hosts"
    -o LogLevel=ERROR -o ServerAliveInterval=15 -o ServerAliveCountMax=8
  )
  VM_BOOT_STARTED=$SECONDS
  log "booting VM: -enable-kvm -m $OSS_RAM_MB -smp $OSS_CPUS, ssh on 127.0.0.1:$SSH_PORT (only forwarded port)"
  qemu-system-x86_64 \
    -name kovo-oss-dogfood \
    -enable-kvm -cpu host -m "$OSS_RAM_MB" -smp "$OSS_CPUS" \
    -display none -monitor none -serial "file:$WORKDIR/serial.log" \
    -drive "file=$WORKDIR/overlay.qcow2,if=virtio,format=qcow2,discard=unmap" \
    -drive "file=$WORKDIR/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    </dev/null >/dev/null 2>&1 &
  QEMU_PID=$!
}

transfer_key() {
  # Key bytes travel only over SSH stdin into a 0600 file; never argv, never logged.
  vm_ssh 'umask 077; mkdir -p /tmp/oss-dogfood && cat > /tmp/oss-dogfood/openrouter.key && chmod 600 /tmp/oss-dogfood/openrouter.key' < "$KEY_FILE"
  log "openrouter key: transferred over SSH stdin into a 0600 VM temp file (value not printed)"
}

# ---------------------------------------------------------------------------------------------
# Multi-profile failover seeding (host's enabled model_profiles chain, priority DESC)
# ---------------------------------------------------------------------------------------------

# Host-side reader for $KOVO_DATA_DIR (node:sqlite, read-only). Modes (argv: <mode> <path>):
#   manifest <dataDir>      -> stdout: secret-free JSON {profiles: [{name, priority, model, protocol}], skipped: [...]}.
#                              Credential files are only lstat/access-checked (never opened): safe for --dry-run.
#   bundle <dataDir>        -> stdout: ONE JSON bundle WITH each profile's trimmed secret. Callers must pipe it
#                              straight into SSH stdin (never a shell variable, file in a repo, argv, or env).
#   summarize-bundle <file> -> stdout: secret-free manifest of a pre-built bundle (--profiles-bundle).
# Only `enabled = 1` rows, ordered `priority DESC, updated_at DESC`. Credentials must be regular (non-symlink),
# owner-only files under <dataDir>/credentials/<credential_id>; anything else is skipped with a reason code.
oss_profiles_js() {
  cat <<'EOF'
import { accessSync, constants, existsSync, lstatSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
const [mode, target] = process.argv.slice(1)
const MAX_PROFILES = 32
const CRED_ID_RE = /^[A-Za-z0-9._-]{1,200}$/
const label = (s, n = 64) => String(s ?? '').replace(/[^\x20-\x7e]/g, '').trim().slice(0, n)
const fail = (msg) => { process.stderr.write(`[profiles] ${msg}\n`); process.exit(3) }
const publicView = (p) => ({ name: label(p.name), priority: Number(p.priority), model: label(p.model, 128), protocol: label(p.protocol, 32) })
function credentialProblem(dir, id) {
  if (typeof id !== 'string' || !CRED_ID_RE.test(id) || id.startsWith('.')) return 'invalid_credential_id'
  const path = join(dir, 'credentials', id)
  let st
  try { st = lstatSync(path) } catch { return 'credential_missing' }
  if (!st.isFile()) return 'credential_not_regular_file'
  if ((st.mode & 0o077) !== 0) return 'credential_not_owner_only'
  try { accessSync(path, constants.R_OK) } catch { return 'credential_unreadable' }
  return null
}
function readRows(dir) {
  const dbPath = join(dir, 'kovo.sqlite')
  if (!existsSync(dbPath)) return { rows: [], reason: 'no_database' }
  let db
  try {
    db = new DatabaseSync(dbPath, { readOnly: true })
    const rows = db.prepare(`SELECT name, endpoint, model, protocol, credential_id AS credentialId, priority,
        context_window AS contextWindow, max_tokens AS maxTokens, thinking_level AS thinkingLevel,
        role_affinity AS roleAffinity, input_cost_per_mtok AS inputCostPerMtok,
        cached_input_cost_per_mtok AS cachedInputCostPerMtok, output_cost_per_mtok AS outputCostPerMtok
      FROM model_profiles WHERE enabled = 1 ORDER BY priority DESC, updated_at DESC`).all()
    return { rows, reason: null }
  } catch {
    return { rows: [], reason: 'database_unreadable' }
  } finally {
    try { db?.close() } catch { /* read-only handle */ }
  }
}
function collect(dir, withKeys) {
  const { rows, reason } = readRows(dir)
  const profiles = []
  const skipped = []
  for (const row of rows) {
    let problem = credentialProblem(dir, row.credentialId)
    let key = ''
    if (!problem && withKeys) {
      try { key = readFileSync(join(dir, 'credentials', row.credentialId), 'utf8').trim() } catch { problem = 'credential_unreadable' }
      if (!problem && !key) problem = 'credential_empty'
      if (!problem && (key.length > 512 || !/^[\x21-\x7e]+$/.test(key))) problem = 'credential_malformed'
    }
    if (!problem && profiles.length >= MAX_PROFILES) problem = 'profile_cap_reached'
    if (problem) { skipped.push({ ...publicView(row), reason: problem }); continue }
    const profile = {
      name: row.name, endpoint: row.endpoint, model: row.model, protocol: row.protocol, priority: Number(row.priority), enabled: true,
      contextWindow: row.contextWindow, maxTokens: row.maxTokens, thinkingLevel: row.thinkingLevel, roleAffinity: row.roleAffinity,
      inputCostPerMtok: row.inputCostPerMtok, cachedInputCostPerMtok: row.cachedInputCostPerMtok, outputCostPerMtok: row.outputCostPerMtok,
    }
    profiles.push(withKeys ? { ...profile, key } : profile)
  }
  return { profiles, skipped, reason }
}
if (mode === 'manifest') {
  const { profiles, skipped, reason } = collect(target, false)
  console.log(JSON.stringify({ profiles: profiles.map(publicView), skipped, reason }))
} else if (mode === 'bundle') {
  const { profiles, skipped, reason } = collect(target, true)
  if (!profiles.length) fail(`no enabled model profiles with readable owner-only credentials (${reason ?? 'none_usable'})`)
  if (skipped.length) process.stderr.write(`[profiles] skipped ${skipped.length} enabled profile(s): ${skipped.map(s => `${s.name} (${s.reason})`).join(', ')}\n`)
  process.stdout.write(JSON.stringify({ version: 1, order: 'priority DESC, updated_at DESC', profiles }) + '\n')
} else if (mode === 'summarize-bundle') {
  let bundle
  try { bundle = JSON.parse(readFileSync(target, 'utf8')) } catch { fail('model-profile bundle is not valid JSON') }
  const list = Array.isArray(bundle?.profiles) ? bundle.profiles : []
  const valid = list.filter(p => p && typeof p === 'object' && typeof p.name === 'string' && typeof p.key === 'string' && p.key.trim()
    && typeof p.endpoint === 'string' && typeof p.model === 'string' && typeof p.protocol === 'string' && Number.isInteger(p.priority))
  if (!valid.length || valid.length !== list.length || list.length > MAX_PROFILES) fail('model-profile bundle is malformed')
  console.log(JSON.stringify({ profiles: valid.map(publicView), skipped: [], reason: null }))
} else {
  fail('unknown mode')
}
EOF
}

# Runs oss_profiles_js. Values on argv are a mode word + a path only (never secrets).
oss_profiles_node() {
  node --input-type=module -e "$(oss_profiles_js)" "$1" "$2"
}

# `Name (priority), ...` from a secret-free manifest on stdin.
oss_profile_summary() {
  jq -r '[.profiles[] | "\(.name) (\(.priority))"] | join(", ")'
}

# Secret-free manifest JSON for a data dir ('' when node is unavailable or the probe fails).
oss_profile_manifest() {
  local dir="$1"
  command -v node >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || return 0
  [[ -d "$dir" && -f "$dir/kovo.sqlite" ]] || return 0
  oss_profiles_node manifest "$dir" 2>/dev/null || true
}

# In-container (or lab-box) multi-profile seeder: reads the bundle from stdin ONLY and saves every profile, in bundle
# (priority DESC) order, through Kovo's real saveModelProfile into $SMOKE_DATA_DIR. The host already validated
# these profiles when they were saved there, so no live connection probe is repeated per profile; the failover
# chain handles an unhealthy provider at run time. Prints one secret-free JSON line (names/priorities/models only).
oss_seed_profiles_js() {
  cat <<'EOF'
import { mkdirSync, readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const root = process.env.KOVO_SEED_APP_ROOT || '/app'
const dataDir = process.env.SMOKE_DATA_DIR
const FIELDS = ['name', 'endpoint', 'model', 'protocol', 'priority', 'contextWindow', 'maxTokens', 'thinkingLevel', 'roleAffinity',
  'inputCostPerMtok', 'cachedInputCostPerMtok', 'outputCostPerMtok']
const label = (s, n = 64) => String(s ?? '').replace(/[^\x20-\x7e]/g, '').trim().slice(0, n)
const out = (o, code = 0) => { console.log(JSON.stringify(o)); process.exitCode = code }
let bundle = null
try { bundle = JSON.parse(readFileSync(0, 'utf8')) } catch { /* reported below */ }
const profiles = Array.isArray(bundle?.profiles) ? bundle.profiles : []
const keys = profiles.map(p => (typeof p?.key === 'string' ? p.key.trim() : '')).filter(k => k.length >= 4)
const scrub = (s) => {
  let t = String(s ?? '')
  for (const k of keys) t = t.split(k).join('[REDACTED]')
  return t.replace(/sk-[A-Za-z0-9_-]{8,}/g, '[REDACTED]').replace(/[^\x20-\x7e]/g, '').slice(0, 200)
}
if (!dataDir) {
  out({ ok: false, error: 'SMOKE_DATA_DIR unset' }, 3)
} else if (!profiles.length || profiles.length > 32) {
  out({ ok: false, error: 'empty or malformed model-profile bundle on stdin' }, 3)
} else {
  const { Store } = await import(pathToFileURL(root + '/src/server/store.ts').href)
  const { saveModelProfile } = await import(pathToFileURL(root + '/src/server/runtime/llm/model-settings.ts').href)
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const storage = new Store(dataDir, { autoRecover: false })
  const seeded = []
  const failed = []
  try {
    for (const p of profiles) {
      const input = { key: typeof p?.key === 'string' ? p.key : '', enabled: true }
      for (const f of FIELDS) if (p?.[f] !== undefined && p?.[f] !== null) input[f] = p[f]
      const view = { name: label(p?.name), priority: Number(p?.priority), model: label(p?.model, 128), protocol: label(p?.protocol, 32) }
      try {
        const saved = await saveModelProfile(input, storage, { skipConnectionCheck: true })
        seeded.push({ ...view, profileId: saved.id })
      } catch (err) {
        failed.push({ ...view, error: scrub(err instanceof Error ? err.message : err) })
      }
    }
  } finally {
    storage.close()
  }
  out({ ok: seeded.length > 0, mode: 'multi-profile', seeded, failed }, seeded.length > 0 ? 0 : 4)
}
EOF
}

# Resolves OSS_PROFILE_SEED_MODE (multi-profile | single-openrouter). Explicit single-profile signals (--key-file,
# $KOVO_OPENROUTER_KEY_FILE, --single-openrouter, --model) keep the legacy single-OpenRouter path byte-for-byte;
# --profiles-from-data-dir / --profiles-bundle force multi-profile (and fail fast when unusable); otherwise
# multi-profile auto-enables when $KOVO_DATA_DIR holds >= 1 enabled profile with an owner-only credential.
oss_resolve_profile_seed_mode() {
  local explicit_single=0 count=0
  [[ -n "$KEY_FILE" || "$OSS_SINGLE_OPENROUTER" -eq 1 || "$OSS_MODEL_EXPLICIT" -eq 1 ]] && explicit_single=1
  if [[ -n "$OSS_PROFILES_BUNDLE" ]]; then
    [[ "$explicit_single" -eq 0 && -z "$OSS_PROFILES_DATA_DIR" ]] \
      || usage_error "--profiles-bundle cannot be combined with --key-file / --single-openrouter / --model / --profiles-from-data-dir."
    [[ "$OSS_PROFILES_BUNDLE" != *$'\n'* ]] || usage_error "Invalid --profiles-bundle path."
    OSS_PROFILE_SEED_MODE="multi-profile"
    OSS_PROFILE_SOURCE="--profiles-bundle (pre-built 0600 bundle)"
    return 0
  fi
  if [[ -n "$OSS_PROFILES_DATA_DIR" ]]; then
    [[ "$explicit_single" -eq 0 ]] \
      || usage_error "--profiles-from-data-dir cannot be combined with --key-file / --single-openrouter / --model."
    [[ "$OSS_PROFILES_DATA_DIR" != *$'\n'* ]] || usage_error "Invalid --profiles-from-data-dir path."
    command -v node >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 \
      || { log "--profiles-from-data-dir needs node (>= 22.5, node:sqlite) and jq on the host."; exit 3; }
    OSS_PROFILE_MANIFEST_JSON="$(oss_profile_manifest "$OSS_PROFILES_DATA_DIR")"
    count="$(jq -r '.profiles | length' <<<"${OSS_PROFILE_MANIFEST_JSON:-"{}"}" 2>/dev/null || echo 0)"
    if [[ ! "$count" =~ ^[0-9]+$ ]] || (( count < 1 )); then
      log "--profiles-from-data-dir $OSS_PROFILES_DATA_DIR: no enabled model profile with a readable owner-only credential."
      exit 3
    fi
    OSS_PROFILE_SEED_MODE="multi-profile"
    OSS_PROFILE_SOURCE="--profiles-from-data-dir $OSS_PROFILES_DATA_DIR"
    return 0
  fi
  if [[ "$explicit_single" -eq 0 ]]; then
    OSS_PROFILE_MANIFEST_JSON="$(oss_profile_manifest "$KOVO_HOST_DATA_DIR")"
    count="$(jq -r '.profiles | length' <<<"${OSS_PROFILE_MANIFEST_JSON:-"{}"}" 2>/dev/null || echo 0)"
    if [[ "$count" =~ ^[0-9]+$ ]] && (( count >= 1 )); then
      OSS_PROFILES_DATA_DIR="$KOVO_HOST_DATA_DIR"
      OSS_PROFILE_SEED_MODE="multi-profile"
      OSS_PROFILE_SOURCE="KOVO_DATA_DIR auto-detect ($KOVO_HOST_DATA_DIR)"
      return 0
    fi
  fi
  OSS_PROFILE_MANIFEST_JSON=""
  OSS_PROFILE_SEED_MODE="single-openrouter"
  OSS_PROFILE_SOURCE=""
}

# Secret-free one-line description of the resolved multi-profile chain (empty in single-openrouter mode).
oss_profile_chain_desc() {
  [[ -n "$OSS_PROFILE_MANIFEST_JSON" ]] || return 0
  local count summary skipped
  count="$(jq -r '.profiles | length' <<<"$OSS_PROFILE_MANIFEST_JSON")"
  summary="$(oss_profile_summary <<<"$OSS_PROFILE_MANIFEST_JSON")"
  skipped="$(jq -r '[.skipped[] | "\(.name) (\(.reason))"] | join(", ")' <<<"$OSS_PROFILE_MANIFEST_JSON")"
  printf '%s enabled (priority DESC): %s%s' "$count" "$summary" "${skipped:+; skipped: $skipped}"
}

# Bundle bytes travel only host -> SSH stdin -> VM-local 0600 file; never argv/env/cloud-init/logs.
transfer_profiles_bundle() {
  local remote='umask 077; mkdir -p /tmp/oss-dogfood && cat > /tmp/oss-dogfood/profiles.bundle.json && chmod 600 /tmp/oss-dogfood/profiles.bundle.json'
  if [[ -n "$OSS_PROFILES_BUNDLE" ]]; then
    vm_ssh "$remote" < "$OSS_PROFILES_BUNDLE" || die "Could not transfer the model-profile bundle into the VM."
  else
    oss_profiles_node bundle "$OSS_PROFILES_DATA_DIR" | vm_ssh "$remote" \
      || die "Could not build/transfer the model-profile bundle from $OSS_PROFILES_DATA_DIR."
  fi
  log "model profiles: $(jq -r '.profiles | length' <<<"$OSS_PROFILE_MANIFEST_JSON")-profile bundle transferred over SSH stdin into a 0600 VM temp file (values not printed)"
}

# Run-time (non-dry-run) checks for multi-profile mode: the pre-built bundle must be owner-only and well-formed; its
# secret-free manifest feeds the host log line. Data-dir mode reuses the manifest computed at validation time.
oss_prepare_profile_seed() {
  if [[ -n "$OSS_PROFILES_BUNDLE" ]]; then
    assert_key_file_safe "$OSS_PROFILES_BUNDLE"
    command -v node >/dev/null 2>&1 || { log "--profiles-bundle needs node on the host."; exit 3; }
    OSS_PROFILE_MANIFEST_JSON="$(oss_profiles_node summarize-bundle "$OSS_PROFILES_BUNDLE")" || die "Invalid --profiles-bundle."
  fi
  log "model profiles: multi-profile seeding, $(oss_profile_chain_desc) (values redacted)"
}

# ---------------------------------------------------------------------------------------------
# In-VM scripts
# ---------------------------------------------------------------------------------------------

# Secret-free counters + confirmed findings for the scan run (executed inside the kovo container).
# Only ids, severities, CWE, truncated titles, METHOD + pathname, oracle kind, and replay-spec presence
# leave the VM — never request/response bodies, cookies, query strings, or probe payloads.
findings_js() {
  cat <<'EOF'
import { DatabaseSync } from 'node:sqlite'
import { join } from 'node:path'
const dataDir = process.env.OSS_DATA_DIR
const runId = process.env.OSS_RUN_ID
const clean = (s, n) => (s == null ? null : String(s).replace(/[^\x20-\x7e]/g, '').slice(0, n))
const short = err => clean(err instanceof Error ? err.message : err, 200)
function endpointOf(specText, origin) {
  let spec
  try { spec = JSON.parse(specText) } catch { return null }
  const seen = new Set()
  const stack = [spec]
  while (stack.length) {
    const node = stack.pop()
    if (!node || typeof node !== 'object' || seen.has(node)) continue
    seen.add(node)
    const url = typeof node.url === 'string' ? node.url : typeof node.path === 'string' ? node.path : null
    if (url) {
      try {
        const u = new URL(url, origin || 'http://target.invalid')
        const method = typeof node.method === 'string' ? node.method.toUpperCase().slice(0, 10) : 'GET'
        return clean(method + ' ' + u.pathname, 160)
      } catch { /* keep looking */ }
    }
    for (const v of Object.values(node)) if (v && typeof v === 'object') stack.push(v)
  }
  return null
}
const out = {
  static_routes_count: 0, wb_hypotheses_count: 0, wb_hypotheses_source: 'legacy', confirmed_findings: [], findings_total: 0,
  v9_tool_counts: {}, wave2_turns: 0, wb_mode: null, verify_reject_counts: {}, verify_outcomes: {}, matrix_sweep: null,
  top_rejected_attempts: [], matrix_sweep_details: null, spend_stop_reason: null,
}
const V9_TOOL_KEYS = [
  'repo_bash', 'read_source', 'grep_source', 'http_send', 'verify_chain', 'race_burst',
  'code_graph', 'submit_verify_script', 'verify_corroborated', 'mint_canary', 'check_canary', 'browser_verify',
]
const WB_MODES = ['sharded_app', 'chunked']
const num = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null)
const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
try {
  // Counter queries are best-effort across schema versions; failures are surfaced, never silently zeroed.
  const count = (label, sql, ...args) => {
    try { return Number(db.prepare(sql).get(...args)?.n ?? 0) } catch (err) {
      (out.counter_errors ??= []).push(label + ': ' + short(err))
      return 0
    }
  }
  // v9 Option 7 telemetry events (latest per kind; numeric/enum fields only — never message text or raw detail).
  const v9Event = kind => {
    try {
      const row = db.prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1').get(runId, kind)
      const detail = row?.detail ? JSON.parse(row.detail) : null
      return detail && typeof detail === 'object' ? detail : null
    } catch (err) {
      (out.counter_errors ??= []).push(kind + ': ' + short(err))
      return null
    }
  }
  const wbPlan = v9Event('v9.option7.wb_plan')
  const completed = v9Event('v9.option7.completed')
  // spend_stop_reason: SpendController stop enum when it fired, else the engine termination enum (completed /
  // budget_exhausted / timed_out / aborted / failed). Fixed allowlists only — never message text.
  const SPEND_STOP_REASONS = ['deadline_reached', 'request_budget_reached', 'budget_exhausted', 'spend_target_reached', 'frontier_provably_empty']
  const TERMINATION_REASONS = ['completed', 'budget_exhausted', 'timed_out', 'aborted', 'failed']
  const engineEnd = completed ?? v9Event('v9.option7.failed')
  const spendStop = engineEnd?.spendController?.stopReason
  out.spend_stop_reason = SPEND_STOP_REASONS.includes(spendStop) ? spendStop
    : TERMINATION_REASONS.includes(engineEnd?.terminationReason) ? engineEnd.terminationReason : null
  const matrix = v9Event('v9.option7.wb_static_matrix')
  out.static_routes_count = Math.max(num(matrix?.staticRoutes) ?? 0, count('static_routes', `SELECT COUNT(*) AS n FROM endpoints WHERE run_id = ? AND (code_location IS NOT NULL
    OR source IN ('route_map', 'program_graph', 'static', 'static_route', 'code', 'sast', 'whitebox'))`, runId))
  const planHyp = num(wbPlan?.hypothesesCount) ?? 0
  const completedHyp = num(completed?.codeAuditHypotheses) ?? 0
  if (planHyp > 0 || completedHyp > 0) {
    out.wb_hypotheses_count = Math.max(planHyp, completedHyp)
    out.wb_hypotheses_source = planHyp >= completedHyp ? 'v9_wb_plan' : 'v9_completed'
  } else {
    out.wb_hypotheses_count = count('wb_hypotheses', `SELECT COUNT(*) AS n FROM chain_steps WHERE run_id = ? AND (lower(category) LIKE '%whitebox%'
      OR lower(skills) LIKE '%whitebox%' OR lower(title) LIKE '%white-box%' OR lower(title) LIKE '%whitebox%')`, runId)
      + count('wb_hypothesis_facts', `SELECT COUNT(*) AS n FROM facts WHERE run_id = ? AND lower(kind) LIKE '%hypothesis%'`, runId)
  }
  const toolCounts = completed?.toolCounts && typeof completed.toolCounts === 'object' ? completed.toolCounts : {}
  for (const key of V9_TOOL_KEYS) out.v9_tool_counts[key] = num(toolCounts[key]) ?? 0
  out.wave2_turns = num(completed?.wave2Turns) ?? 0
  const mode = WB_MODES.includes(matrix?.mode) ? matrix.mode : WB_MODES.includes(wbPlan?.auditMode) ? wbPlan.auditMode : null
  out.wb_mode = mode
  // Verify rejection tally: structured enum codes ONLY (failedStage / rejectedBy, else the leading snake_case code of
  // the kernel reason). Reason text, URLs, bodies, cookies, tokens, and payloads never leave the VM: every key must
  // match a strict [a-z0-9_] code shape, hex-like runs are refused, and anything else is counted as `unclassified`.
  const VERIFY_KINDS = { 'v9.option7.verify_result': 'verify_chain', 'v9.option7.submit_verify_script': 'submit_verify_script', 'v9.option7.corroborated_verify': 'verify_corroborated' }
  const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/
  const REASON_CODE_RE = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?:\s*\(([a-z][a-z0-9_]*)\))?(?:\s*:\s*([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?![A-Za-z0-9_]))?/
  const MAX_REJECT_CODES = 40
  const enumCode = v => {
    if (typeof v !== 'string') return null
    const t = v.trim().toLowerCase()
    return t.length <= 64 && CODE_RE.test(t) && !/[0-9a-f]{16,}/.test(t) ? t : null
  }
  // Composite rejections keep the exact CompositeFailureStage (7-value enum) instead of collapsing to
  // `composite_stage_rejected`: a structured stage field when the emitter carries one, else the kernel's own
  // "rejected at stage '<stage>'" marker matched against the fixed allowlist. Only the enum value ever leaves the VM.
  const COMPOSITE_STAGES = ['schema', 'dag_topology', 'transcript_integrity', 'edge_binding', 'attacker_provenance', 'replay_mode', 'terminal_impact']
  const COMPOSITE_STAGE_MARKER_RE = /\brejected at stage '([a-z_]{1,32})'/
  const compositeStage = v => (typeof v === 'string' && COMPOSITE_STAGES.includes(v.trim()) ? v.trim() : null)
  const isCompositeRejection = d => d.failedStage === 'composite_stage_rejected' || d.rejectedBy === 'composite_receipt'
    || (typeof d.reason === 'string' && d.reason.trim().startsWith('composite_stage_rejected'))
  const compositeStageOf = d => {
    const direct = compositeStage(d.compositeFailedStage) ?? compositeStage(d.compositeStage) ?? compositeStage(d.failedStage)
    if (direct || !isCompositeRejection(d)) return direct
    for (const text of [d.reason, d.scriptReason]) {
      const m = typeof text === 'string' ? COMPOSITE_STAGE_MARKER_RE.exec(text.slice(0, 400)) : null
      if (m && compositeStage(m[1])) return m[1]
    }
    return null
  }
  const rejectCodeOf = d => {
    const composite = compositeStageOf(d)
    if (composite) return 'composite_stage_rejected:' + composite
    const stage = enumCode(d.failedStage)
    if (stage) {
      if (stage.startsWith('preflight_')) {
        const sub = enumCode(d.errorCode)
        if (sub) return stage + ':' + sub
      }
      return stage
    }
    const by = enumCode(d.rejectedBy)
    if (by) return by
    const m = typeof d.reason === 'string' ? REASON_CODE_RE.exec(d.reason.trim()) : null
    const lead = m ? enumCode(m[1]) : null
    if (lead) { const sub = enumCode(m[3]); return sub ? lead + ':' + sub : lead }
    return typeof d.scriptReason === 'string' && d.scriptReason.trim().toLowerCase().startsWith('compile:') ? 'compile_failed' : 'unclassified'
  }
  // top_rejected_attempts: secret-free per-attempt forensics grouped by (tool, oracle, METHOD, path template, op id,
  // failed stage, reject code). Paths come only from the host-recorded terminal exchange's method + path (query and
  // fragment dropped; any segment that is not a plain word becomes :id), structured enum fields must be identifier-shaped,
  // and every emitted string must match [A-Za-z0-9_.:/\- ]{1,80} and not look like a token (else it becomes null).
  // Bodies, headers, cookies, query values, probe strings, and reason text are never read for this projection.
  const FORENSIC_TOP = 20
  const FORENSIC_GROUP_CAP = 2000
  const META_MAX = 80
  const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
  const tokenPiece = p => p.length >= 32 || (p.length >= 16 && /[0-9]/.test(p)) || /^[0-9a-f]{12,}$/i.test(p)
  // Kovo canary markers (kovo-canary-*, kovo_tc_*, kovo_canary_*) are refused outright; enum ids such as tenancy_canary stay.
  const tokenLike = s => /kovo[-_](?:canary|tc)[-_]/i.test(s) || s.split(/[^A-Za-z0-9]+/).some(tokenPiece)
  // Route words, op ids, and oracle ids are lower/camel-case; an ALL-CAPS word piece (>= 4 chars, no lowercase) is
  // marker/constant-shaped (sentinels, secrets, env names), so identifier and path-segment slots refuse it.
  const markerLike = s => s.split(/[^A-Za-z0-9]+/).some(p => p.length >= 4 && /[A-Z]/.test(p) && !/[a-z]/.test(p))
  const finalMeta = v => {
    if (v == null) return null
    const t = String(v).trim()
    return t && t.length <= META_MAX && /^[A-Za-z0-9_.:\/\- ]+$/.test(t) && !tokenLike(t) ? t : null
  }
  const metaId = v => {
    if (typeof v !== 'string') return null
    const t = v.trim()
    return t.length <= META_MAX && /^[A-Za-z][A-Za-z0-9_.:-]*$/.test(t) && !tokenLike(t) && !markerLike(t) ? t : null
  }
  const SEGMENT_RE = /^(?:v[0-9]{1,2}|[A-Za-z_][A-Za-z_.-]{0,39})$/
  const pathTemplateOf = raw => {
    if (typeof raw !== 'string' || !raw || raw.length > 4096) return null
    let pathname
    try { pathname = new URL(raw, 'http://target.invalid').pathname } catch { return null }
    const tpl = pathname.split('/').map((seg, i) => (i === 0 || seg === '' || (SEGMENT_RE.test(seg) && !/canary/i.test(seg) && !tokenLike(seg) && !markerLike(seg)) ? seg : ':id')).join('/')
    return finalMeta(tpl.length > META_MAX ? tpl.slice(0, META_MAX) : tpl)
  }
  const OP_RE = /^[A-Za-z_][A-Za-z0-9_]{0,39}(?:\.[A-Za-z_][A-Za-z0-9_]{0,39}){0,4}$/
  const opIdOf = (d, raw) => {
    for (const v of [d.opId, d.operationId, d.operationName, d.params?.operationName]) {
      const t = typeof v === 'string' && OP_RE.test(v.trim()) ? metaId(v.trim()) : null
      if (t) return t
    }
    if (typeof raw !== 'string') return null
    let segs
    try { segs = new URL(raw, 'http://target.invalid').pathname.split('/') } catch { return null }
    const at = segs.findIndex(seg => seg.toLowerCase() === 'trpc')
    const first = at >= 0 && segs[at + 1] ? segs[at + 1].split(',')[0] : ''
    return OP_RE.test(first) ? metaId(first) : null
  }
  let exchangeStmt = null
  try {
    if (db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'broker_exchanges'").get()) {
      exchangeStmt = db.prepare('SELECT method, path_and_query AS p FROM broker_exchanges WHERE id = ? AND run_id = ?')
    }
  } catch (err) {
    (out.counter_errors ??= []).push('top_rejected_attempts: ' + short(err))
  }
  const exchangeCache = new Map()
  const exchangeOf = id => {
    if (!exchangeStmt || typeof id !== 'string' || !id || id.length > 128) return null
    if (exchangeCache.has(id)) return exchangeCache.get(id)
    let row = null
    try { row = exchangeStmt.get(id, runId) ?? null } catch { row = null }
    if (exchangeCache.size < 10000) exchangeCache.set(id, row)
    return row
  }
  const forensicGroups = new Map()
  const recordRejectedAttempt = (tool, d, reasonCode) => {
    const ex = exchangeOf(d.terminalExchangeId)
    const rawMethod = ex?.method ?? d.method ?? d.params?.method
    const rawPath = ex?.p ?? d.path ?? d.params?.path
    const method = typeof rawMethod === 'string' && HTTP_METHODS.has(rawMethod.trim().toUpperCase()) ? rawMethod.trim().toUpperCase() : null
    let entry = {
      tool,
      oracle: metaId(d.oracleId) ?? metaId(d.oracle) ?? metaId(d.vulnClass),
      method,
      pathTemplate: pathTemplateOf(rawPath),
      opId: opIdOf(d, rawPath),
      failedStage: compositeStageOf(d) ?? enumCode(d.failedStage),
      reasonCode: finalMeta(reasonCode),
    }
    let key = JSON.stringify(Object.values(entry))
    if (!forensicGroups.has(key) && forensicGroups.size >= FORENSIC_GROUP_CAP) {
      entry = { tool, oracle: null, method: null, pathTemplate: null, opId: null, failedStage: null, reasonCode: 'other' }
      key = JSON.stringify(Object.values(entry))
    }
    const g = forensicGroups.get(key)
    if (g) g.count += 1
    else forensicGroups.set(key, { ...entry, count: 1 })
  }
  const rejectCounts = {}
  out.verify_outcomes = {}
  for (const label of Object.values(VERIFY_KINDS)) out.verify_outcomes[label] = { confirmed: 0, rejected: 0 }
  try {
    const kinds = Object.keys(VERIFY_KINDS)
    const vrows = db.prepare(`SELECT kind, detail FROM events WHERE run_id = ? AND kind IN (${kinds.map(() => '?').join(', ')}) LIMIT 50000`).all(runId, ...kinds)
    for (const row of vrows) {
      let d = null
      try { d = row.detail ? JSON.parse(row.detail) : null } catch { d = null }
      if (!d || typeof d !== 'object') continue
      const tally = out.verify_outcomes[VERIFY_KINDS[row.kind]]
      if (d.verified === true || d.confirmed === true) { tally.confirmed += 1; continue }
      tally.rejected += 1
      let code = rejectCodeOf(d)
      if (!(code in rejectCounts) && Object.keys(rejectCounts).length >= MAX_REJECT_CODES) code = 'other'
      rejectCounts[code] = (rejectCounts[code] ?? 0) + 1
      recordRejectedAttempt(VERIFY_KINDS[row.kind], d, code)
    }
  } catch (err) {
    (out.counter_errors ??= []).push('verify_reject_counts: ' + short(err))
  }
  out.verify_reject_counts = Object.fromEntries(Object.entries(rejectCounts).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)))
  out.top_rejected_attempts = [...forensicGroups.entries()]
    .sort((a, b) => b[1].count - a[1].count || (a[0] < b[0] ? -1 : 1))
    .slice(0, FORENSIC_TOP)
    .map(([, g]) => ({
      tool: finalMeta(g.tool), oracle: finalMeta(g.oracle), method: finalMeta(g.method), pathTemplate: finalMeta(g.pathTemplate),
      opId: finalMeta(g.opId), failedStage: finalMeta(g.failedStage), reasonCode: finalMeta(g.reasonCode), count: g.count,
    }))
  // v10.matrix_sweep.completed summary from facts (strictly integer counts + boolean aborted; never raw bodies or secrets).
  try {
    const factCols = new Set(db.prepare('PRAGMA table_info(facts)').all().map(r => r.name))
    let ms = null
    if (factCols.has('data')) {
      const msRow = db.prepare(`SELECT data FROM facts WHERE run_id = ? AND (json_extract(data, '$.event') = 'v10.matrix_sweep.completed' OR json_extract(data, '$.subkind') = 'v10.matrix_sweep.completed') ORDER BY rowid DESC LIMIT 1`).get(runId)
      if (msRow?.data) { const parsed = JSON.parse(msRow.data); if (parsed && typeof parsed === 'object') ms = parsed }
    }
    if (!ms && completed?.matrixSweep && typeof completed.matrixSweep === 'object') ms = completed.matrixSweep
    // matrix_sweep_details: pure numeric counters (latest facts/completed sweep, else the no-LLM cutover event); null when absent.
    const hasEvents = Boolean(db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'events'").get())
    const msDetails = ms ?? (hasEvents ? v9Event('v10.matrix_sweep.completed') : null)
    if (msDetails) {
      out.matrix_sweep_details = {
        confirmedCount: num(msDetails.confirmedCount) ?? num(msDetails.confirmedPersisted),
        seededObjectsCount: num(msDetails.seededObjectsCount),
        enrichedRoutesCount: num(msDetails.enrichedRoutesCount),
        slotsPlanned: num(msDetails.slotsPlanned),
        slotsExecuted: num(msDetails.slotsExecuted),
        anomaliesFound: num(msDetails.anomaliesFound),
      }
    }
    if (ms) {
      out.matrix_sweep = {
        slots_planned: num(ms.slotsPlanned) ?? 0,
        slots_executed: num(ms.slotsExecuted) ?? 0,
        anomalies_found: num(ms.anomaliesFound) ?? 0,
        leads_produced: num(ms.leadsProduced) ?? 0,
        elapsed_ms: num(ms.elapsedMs) ?? 0,
        aborted: ms.aborted === true,
      }
    }
  } catch (err) {
    (out.counter_errors ??= []).push('matrix_sweep: ' + short(err))
  }
  out.findings_total = count('findings_total', 'SELECT COUNT(*) AS n FROM findings WHERE run_id = ?', runId)
  const rows = db.prepare(`SELECT f.id AS id, f.finding AS finding, f.replay_spec_id AS rsid, r.spec AS spec, r.proof_kind AS proofKind
    FROM findings f LEFT JOIN replay_specs r ON r.id = f.replay_spec_id
    WHERE f.run_id = ? AND json_extract(f.finding, '$.status') = 'confirmed' LIMIT 200`).all(runId)
  for (const row of rows) {
    let f = {}
    try { f = JSON.parse(row.finding) } catch { f = {} }
    out.confirmed_findings.push({
      id: clean(row.id, 80),
      severity: clean(f.severity, 16),
      cwe: clean(f.cwe, 24),
      title: clean(f.title, 200),
      endpoint: row.spec ? endpointOf(row.spec, f.origin) : null,
      oracle: clean(row.proofKind ?? f.verificationTier ?? f.check?.id ?? null, 64),
      has_replay_spec: Boolean(row.rsid && row.spec),
    })
  }
} catch (err) {
  out.error = short(err)
} finally {
  db.close()
}
console.log(JSON.stringify(out))
EOF
}

# Helpers shared by the driver and the target plugins (shipped into the VM via `declare -f`).
# Contract for plugins: OSS_* variables below are set by the driver; plugins never print secrets.
oss_say() { printf '[vm] %s\n' "$*" >&2; }
oss_rand_hex() { od -An -N"${1:-16}" -tx1 /dev/urandom | tr -d ' \n'; }
oss_compose() { docker compose -p oss-target --project-directory "$OSS_TARGET_DIR" -f "$OSS_TARGET_DIR/compose.yml" "$@"; }
# oss_wait_http <url> <timeout-sec> [accepted-codes-regex]: wait until the URL answers an accepted status.
oss_wait_http() {
  local url="$1" timeout="${2:-600}" accept="${3:-^(200|204|301|302|303|307|308)$}" deadline code
  deadline=$(( SECONDS + timeout ))
  while (( SECONDS < deadline )); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url" 2>/dev/null || true)"
    if [[ "$code" =~ $accept ]]; then printf '%s\n' "$code"; return 0; fi
    sleep 5
  done
  printf '%s\n' "${code:-000}"
  return 1
}
# oss_psql <service> <user> <db> <sql>: run SQL inside the target's own Postgres container.
oss_psql() { oss_compose exec -T "$1" psql -X -q -t -A -v ON_ERROR_STOP=1 -U "$2" -d "$3" -c "$4"; }
# oss_cookie_header <jar>: "name=value; ..." for every cookie in a curl jar (stdout; caller captures it).
oss_cookie_header() { awk -F'\t' 'NF >= 7 && $1 !~ /^# / { sub(/^#HttpOnly_/, "", $1); printf "%s%s=%s", (n++ ? "; " : ""), $6, $7 }' "$1"; }
# oss_write_persona <handle> <authKind> <tenantRef> <roleLabel> [canaryMarker] [privilege]: secret comes from
# the OSS_PERSONA_SECRET env var (never argv); the file is 0600 and owned by the kovo container UID.
# privilege defaults to "owner"; seed_four_personas passes "member" for org_a_member.
oss_write_persona() {
  local handle="$1" kind="$2" tenant="$3" label="$4" canary="${5-}" privilege="${6:-owner}" file="$OSS_PERSONA_DIR/$1.json"
  [[ -n "${OSS_PERSONA_SECRET-}" ]] || { oss_say "persona $handle: empty credential"; return 1; }
  [[ "$privilege" =~ ^(owner|admin|member|viewer)$ ]] || { oss_say "persona $handle: invalid privilege"; return 1; }
  ( umask 077; jq -n --arg kind "$kind" --arg tenant "$tenant" --arg role_label "$label" --arg canary "$canary" \
      --arg privilege "$privilege" --arg origin "$OSS_TARGET_ORIGIN" '{secret: env.OSS_PERSONA_SECRET, authKind: $kind,
        tenantRef: $tenant, roleLabel: $role_label, privilege: $privilege, originAllowlist: [$origin],
        canaryMarkers: (if $canary == "" then [] else [$canary] end)}' > "$file" )
  chown 10001:10001 "$file" && chmod 600 "$file"
  oss_say "persona $handle: written to a VM-local 0600 file (tenant $tenant, $privilege; credential not printed)"
}
# oss_seed_meta <key> <json-value>: secret-free seeding metadata surfaced in the scorecard.
oss_seed_meta() {
  local meta="$OSS_PERSONA_DIR/seed-meta.json"
  [[ -f "$meta" ]] || printf '{}' > "$meta"
  jq --arg k "$1" --argjson v "$2" '.[$k] = $v' "$meta" > "$meta.tmp" && mv -f "$meta.tmp" "$meta"
}

# Driver executed as root inside the VM. Prints progress lines plus one final
# `KOVO_OSS_SCORECARD=<json>` line (secret-free); exits non-zero only on harness failure.
vm_driver_sh() {
  printf '#!/usr/bin/env bash\n'
  declare -f sanitize_boot_log oss_say oss_rand_hex oss_compose oss_wait_http oss_psql oss_cookie_header \
    oss_write_persona oss_seed_meta "${OSS_PLUGIN_FUNCS[@]}"
  local f
  for f in "${OSS_PLUGIN_DEFINED_FUNCS[@]}"; do
    [[ " ${OSS_PLUGIN_FUNCS[*]} " == *" $f "* ]] || declare -f "$f"
  done
  # Every TARGET_* plugin variable (metadata + plugin-private pins such as image names).
  local -a target_vars
  mapfile -t target_vars < <(compgen -v TARGET_)
  declare -p "${target_vars[@]}"
  declare -p OSS_AUTH_PERSONAS OSS_FEATURE_FLAG_ALLOWLIST
  cat <<'EOF'
set -euo pipefail
umask 077
REF="$1"; KOVO_IMAGE="$2"; WORKER_IMAGE="$3"; BUDGET_USD="$4"; DURATION_MIN="$5"; BUDGET_REQUESTS="$6"; COMPOSE_BASE_URL="$7"
PERSONA_MODE="${8:-4}"
FEATURE_FLAGS="${9:-none}"
PROFILE_SEED_MODE="${10:-single-openrouter}"
feature_env=(); feature_flags_json='[]'
WORK=/work
REPO_DIR=/work/repo
OSS_DIR=/tmp/oss-dogfood
KEY_PATH="$OSS_DIR/openrouter.key"
BUNDLE_PATH="$OSS_DIR/profiles.bundle.json"
export OSS_TARGET_DIR=/work/target
export OSS_PERSONA_DIR=/work/personas
export OSS_TARGET_HOST=oss-target
export OSS_TARGET_PORT="$TARGET_PORT"
export OSS_TARGET_ORIGIN="http://${OSS_TARGET_HOST}:${TARGET_PORT}"
KOVO_DIR=/opt/kovo-oss-dogfood
KOVO_PROJECT=kovo-oss-dogfood
KOVO=(docker compose -p "$KOVO_PROJECT" --project-directory "$KOVO_DIR" -f "$KOVO_DIR/docker-compose.yml" -f "$KOVO_DIR/compose.oss-dogfood.yml")
DATA_DIR=/data/oss-dogfood/data
SCAN_OUT=/data/oss-dogfood
NODE_FLAGS=(--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000)
step=init; commit_sha=""; target_health=0; personas_ok=false; seed_meta='{}'; seed_ok=false
persona_matrix='{}'
profile_seed='{}'
cli_exit=-1; run_id=""; scan='{}'; wb='{}'; errors='[]'; CONTAINER=""
add_error() { errors="$(jq -c --arg e "$1" '. + [$e]' <<<"$errors")"; }
emit() {
  jq -cn --arg target "$TARGET_NAME" --arg ref "$REF" --arg sha "$commit_sha" --arg status "${1}" \
    --arg tenancy "$TARGET_TENANCY_MODEL" --arg runId "$run_id" --arg cliExit "$cli_exit" \
    --arg health "$target_health" --argjson personas "$personas_ok" --argjson seedMeta "$seed_meta" \
    --argjson personaMatrix "${persona_matrix:-"{}"}" --argjson profileSeed "${profile_seed:-"{}"}" \
    --argjson seeded "$seed_ok" --argjson scan "$scan" --argjson wb "$wb" --argjson errors "$errors" \
    --argjson featureFlags "${feature_flags_json:-[]}" \
    --arg kovoImage "$KOVO_IMAGE" --arg budget "$BUDGET_USD" '{
      target: $target, ref: $ref, commit_sha: (if $sha == "" then null else $sha end),
      status: (if $status == "complete" then ($scan.status // "unknown") else $status end),
      spend_usd: ($scan.costUsd // 0), budget_usd: ($budget | tonumber),
      phase0_completed: ($scan.phase0Completed // false), endpoints_count: ($scan.endpointsCount // 0),
      static_routes_count: ($wb.static_routes_count // 0), wb_hypotheses_count: ($wb.wb_hypotheses_count // 0),
      wb_hypotheses_source: ($wb.wb_hypotheses_source // "legacy"), v9_tool_counts: ($wb.v9_tool_counts // {}),
      wave2_turns: ($wb.wave2_turns // 0), wb_mode: ($wb.wb_mode // null),
      verify_reject_counts: ($wb.verify_reject_counts // {}), verify_outcomes: ($wb.verify_outcomes // {}), matrix_sweep: ($wb.matrix_sweep // null),
      matrix_sweep_details: ($wb.matrix_sweep_details // null), top_rejected_attempts: ($wb.top_rejected_attempts // []), feature_flags: $featureFlags,
      spend_stop_reason: ($wb.spend_stop_reason // null),
      findings_total: ($wb.findings_total // 0), confirmed_findings: ($wb.confirmed_findings // []),
      counter_errors: (($wb.counter_errors // []) + (if $wb.error then [$wb.error] else [] end)),
      turns_used: ($scan.turnsUsed // 0), durable_transcript_turns: ($scan.durableTranscriptTurns // 0),
      transcripts_missing: ($scan.transcriptsMissing // 0),
      run_id: (if $runId == "" then null else $runId end), cli_exit: (($cliExit | tonumber?) // -1), kovo_image: $kovoImage,
      target_health_http: (($health | tonumber?) // 0), tenancy_model: $tenancy, personas_seeded: $personas, persona_seed: $seedMeta,
      persona_matrix: $personaMatrix,
      model_profile_seeded: $seeded, model_profile_seed: $profileSeed, errors: $errors
    }'
}
finish() {
  local rc=$?
  trap - EXIT
  set +e
  [[ -f "$KEY_PATH" ]] && { shred -u "$KEY_PATH" 2>/dev/null || rm -f "$KEY_PATH"; }
  [[ -f "$BUNDLE_PATH" ]] && { shred -u "$BUNDLE_PATH" 2>/dev/null || rm -f "$BUNDLE_PATH"; }
  if [[ "$rc" -ne 0 ]]; then add_error "harness failed at step $step"; fi
  printf 'KOVO_OSS_SCORECARD=%s\n' "$(emit "$([[ "$rc" -eq 0 ]] && echo complete || echo harness_error)")"
  exit "$rc"
}
trap finish EXIT
oss_say "driver: target=$TARGET_NAME ref=$REF"
# Re-validate the v10 engine flags against the allowlist: only exact NAME=1 assignments reach the scan environment.
step=feature-flags
if [[ "$FEATURE_FLAGS" != none ]]; then
  for kv in $FEATURE_FLAGS; do
    name="${kv%%=*}"
    if [[ "$kv" == "$name=1" && " ${OSS_FEATURE_FLAG_ALLOWLIST[*]} " == *" $name "* ]]; then
      feature_env+=(-e "$kv")
      feature_flags_json="$(jq -c --arg f "$name" '. + [$f]' <<<"$feature_flags_json")"
    else
      add_error "unknown_feature_flag"
      exit 2
    fi
  done
fi

step=docker-engine
if [[ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]]; then
  sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 || true
fi
docker_major="$(docker version --format '{{.Server.Version}}' | cut -d. -f1)"
[[ "$docker_major" =~ ^[0-9]+$ ]] && (( docker_major >= 26 )) || { oss_say "Docker Engine 26.0+ required"; exit 1; }
grep -qE "^127\.0\.0\.1[[:space:]]+${OSS_TARGET_HOST}\$" /etc/hosts || printf '127.0.0.1 %s\n' "$OSS_TARGET_HOST" >> /etc/hosts
install -d -m 0755 "$WORK"
install -d -m 0700 "$OSS_TARGET_DIR"
install -d -m 0700 -o 10001 -g 10001 "$OSS_PERSONA_DIR"

step=fetch-source
# Shallow fetch at the ref; then strip every .git (blind white-box protocol).
if command -v git >/dev/null 2>&1; then
  if [[ "$REF" =~ ^[0-9a-f]{40}$ ]]; then
    git init -q "$REPO_DIR" && git -C "$REPO_DIR" fetch -q --depth 1 "$TARGET_REPO_URL" "$REF" && git -C "$REPO_DIR" checkout -q FETCH_HEAD
  else
    git clone -q --depth 1 --branch "$REF" "$TARGET_REPO_URL" "$REPO_DIR"
  fi
  commit_sha="$(git -C "$REPO_DIR" rev-parse HEAD)"
else
  # Ubuntu minimal ships no git: resolve the exact commit, then fetch that commit's tarball (no .git at all).
  slug="${TARGET_REPO_URL#https://github.com/}"; slug="${slug%.git}"
  commit_sha="$(curl -fsSL --proto '=https' --retry 3 -H 'Accept: application/vnd.github.sha' \
    "https://api.github.com/repos/${slug}/commits/${REF//\//%2F}")"
  [[ "$commit_sha" =~ ^[0-9a-f]{40}$ ]] || { oss_say "could not resolve $REF to a commit"; exit 1; }
  install -d -m 0755 "$REPO_DIR"
  curl -fsSL --proto '=https' --retry 3 "https://codeload.github.com/${slug}/tar.gz/${commit_sha}" \
    | tar -xz -C "$REPO_DIR" --strip-components=1 --no-same-owner
fi
find "$REPO_DIR" -name .git -prune -exec rm -rf {} +
if [[ -n "$(find "$REPO_DIR" -name .git -print -quit)" ]]; then oss_say ".git still present after strip"; exit 1; fi
chmod -R go+rX,go-w "$REPO_DIR"
oss_say "source: $TARGET_REPO_URL @ $REF (commit ${commit_sha:0:12}); .git removed"

step=target-up
start_target_in_vm
step=target-health
if target_health="$(wait_for_target_health)"; then
  oss_say "target healthy: $OSS_TARGET_ORIGIN (HTTP $target_health)"
else
  oss_say "target did not become healthy (HTTP ${target_health:-000})"
  add_error "target_unhealthy"
  exit 1
fi

step=seed-personas
# 4-persona matrix: anon (implicit, no credential) + org_a_owner + org_a_member + org_b_owner.
persona_seeder=seed_two_org_personas
if [[ "$PERSONA_MODE" == 4 ]] && declare -F seed_four_personas >/dev/null; then
  persona_seeder=seed_four_personas
  seed_four_personas || add_error "four_persona_seed_failed"
elif seed_two_org_personas; then
  # Legacy seeders write user-a (Org A owner) / user-b (Org B owner): canonicalize onto the matrix handles.
  [[ -s "$OSS_PERSONA_DIR/user-a.json" ]] && mv -f "$OSS_PERSONA_DIR/user-a.json" "$OSS_PERSONA_DIR/org_a_owner.json"
  [[ -s "$OSS_PERSONA_DIR/user-b.json" ]] && mv -f "$OSS_PERSONA_DIR/user-b.json" "$OSS_PERSONA_DIR/org_b_owner.json"
fi
# Legacy mode never scans with a member persona, even if a plugin wrote one.
[[ "$PERSONA_MODE" == 2 ]] && rm -f "$OSS_PERSONA_DIR/org_a_member.json"
persona_present() { [[ -s "$OSS_PERSONA_DIR/$1.json" ]] && echo true || echo false; }
persona_matrix="$(jq -cn --arg mode "$PERSONA_MODE" --arg seeder "$persona_seeder" \
  --argjson a "$(persona_present org_a_owner)" --argjson m "$(persona_present org_a_member)" --argjson b "$(persona_present org_b_owner)" \
  '{requested: ($mode | tonumber), seeder: $seeder, anon: "implicit", org_a_owner: $a, org_a_member: $m, org_b_owner: $b}')"
# Cross-tenant minimum (backward compatible meaning of personas_seeded): both tenant owners present.
if [[ "$(persona_present org_a_owner)" == true && "$(persona_present org_b_owner)" == true ]]; then personas_ok=true; fi
if [[ "$PERSONA_MODE" == 4 && "$(persona_present org_a_member)" != true ]]; then
  add_error "member_persona_missing"
  oss_say "org_a_member not seeded; intra-tenant BFLA checks degraded"
fi
[[ -f "$OSS_PERSONA_DIR/seed-meta.json" ]] && seed_meta="$(jq -c . "$OSS_PERSONA_DIR/seed-meta.json" 2>/dev/null || echo '{}')"
# Scrub seeding scratch (password files, cookie jars, header files, responses) before Kovo mounts the dir.
find "$OSS_PERSONA_DIR" -maxdepth 1 -type f -name '.*' -delete
rm -f "$OSS_PERSONA_DIR/seed-meta.json"
if [[ "$personas_ok" != true ]]; then
  add_error "persona_seed_failed"
  oss_say "persona seeding FAILED; scanning without personas (cross-tenant checks degraded)"
fi

step=kovo-compose
install -d -m 0755 "$KOVO_DIR" "$KOVO_DIR/docker"
if [[ "$COMPOSE_BASE_URL" == local ]]; then
  install -m 0644 "$OSS_DIR/docker-compose.yml" "$KOVO_DIR/docker-compose.yml"
  install -m 0644 "$OSS_DIR/chromium-seccomp.json" "$KOVO_DIR/docker/chromium-seccomp.json"
else
  curl -fsSL --proto '=https' --retry 3 --max-time 60 -o "$KOVO_DIR/docker-compose.yml" "$COMPOSE_BASE_URL/docker-compose.yml"
  curl -fsSL --proto '=https' --retry 3 --max-time 60 -o "$KOVO_DIR/docker/chromium-seccomp.json" \
    "$COMPOSE_BASE_URL/docker/chromium-seccomp.json"
fi
jq -e 'type == "object" and (.syscalls | type == "array")' "$KOVO_DIR/docker/chromium-seccomp.json" >/dev/null
# Pin only the images under test, allow the VM-internal lab origin, and mount source + personas read-only.
cat > "$KOVO_DIR/compose.oss-dogfood.yml" <<YAML
services:
  kovo:
    image: ${KOVO_IMAGE}
    environment:
      KOVO_WORKER_IMAGE: ${WORKER_IMAGE}
      KOVO_ALLOW_LOCAL_LAB: "1"
    volumes:
      - ${REPO_DIR}:${REPO_DIR}:ro
      - ${OSS_PERSONA_DIR}:${OSS_PERSONA_DIR}:ro
YAML
export KOVO_VERSION="${KOVO_IMAGE##*:}"
"${KOVO[@]}" config -q

step=kovo-images
if [[ "$COMPOSE_BASE_URL" == local ]]; then
  docker image inspect "$KOVO_IMAGE" >/dev/null && docker image inspect "$WORKER_IMAGE" >/dev/null
else
  docker pull -q "$KOVO_IMAGE" >/dev/null
  docker pull -q "$WORKER_IMAGE" >/dev/null
fi
"${KOVO[@]}" pull -q docker-proxy >/dev/null

step=kovo-up
if ! "${KOVO[@]}" up -d --no-build --pull never >/dev/null 2>"$OSS_DIR/kovo-up.err"; then
  oss_say "kovo compose up failed: $(sanitize_boot_log < "$OSS_DIR/kovo-up.err" || true)"
  exit 1
fi
CONTAINER="$("${KOVO[@]}" ps -q kovo)"
[[ -n "$CONTAINER" ]] || { oss_say "kovo container missing"; exit 1; }
# Join the target app to Kovo's network under the VM-internal alias (the target stays unexposed).
app_container="$(oss_compose ps -q "$TARGET_APP_SERVICE")"
[[ -n "$app_container" ]] || { oss_say "target app container missing"; exit 1; }
docker network connect --alias "$OSS_TARGET_HOST" "${KOVO_PROJECT}_default" "$app_container"
for _ in $(seq 1 60); do
  [[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8000/health || true)" == 200 ]] && break
  sleep 2
done
reach="$(docker exec "$CONTAINER" node -e '
  fetch(process.argv[1], { redirect: "manual", signal: AbortSignal.timeout(10000) })
    .then(r => console.log(r.status), () => console.log(0))' "$OSS_TARGET_ORIGIN/" 2>/dev/null || echo 0)"
oss_say "kovo -> $OSS_TARGET_ORIGIN reachability: HTTP $reach"
[[ "$reach" =~ ^[1-5][0-9][0-9]$ ]] || { add_error "kovo_cannot_reach_target"; exit 1; }

step=seed-model-profile
if [[ "$PROFILE_SEED_MODE" == multi-profile ]]; then
  # Host failover chain: the 0600 bundle is piped via stdin into saveModelProfile (priority DESC), then shredded.
  [[ -s "$BUNDLE_PATH" ]] || { oss_say "model-profile bundle missing"; add_error "model_profile_bundle_missing"; exit 1; }
  seed_out="$(docker exec -i -w /app -e SMOKE_DATA_DIR="$DATA_DIR" -e KOVO_SEED_APP_ROOT=/app \
    "$CONTAINER" node --input-type=module -e "$(cat "$OSS_DIR/seed-profiles.mjs")" < "$BUNDLE_PATH" 2>/dev/null | tail -n 1 || true)"
  shred -u "$BUNDLE_PATH" 2>/dev/null || rm -f "$BUNDLE_PATH"
  if jq -e '.ok == true and (.seeded | length) > 0' >/dev/null 2>&1 <<<"$seed_out"; then
    seed_ok=true
    profile_seed="$(jq -c '{mode: "multi-profile", order: "priority DESC",
      seeded: [.seeded[] | {name, priority}], failed: [(.failed // [])[] | {name, priority}]}' <<<"$seed_out")"
    n_seeded="$(jq -r '.seeded | length' <<<"$seed_out")"
    oss_say "seeded $n_seeded model profile$([[ "$n_seeded" == 1 ]] || echo s) (priority DESC): $(jq -r '[.seeded[] | "\(.name) (\(.priority))"] | join(", ")' <<<"$seed_out")"
    if [[ "$(jq -r '(.failed // []) | length' <<<"$seed_out")" != 0 ]]; then
      add_error "model_profile_partial_seed"
      oss_say "model profiles NOT seeded: $(jq -r '[.failed[] | "\(.name) (\(.priority))"] | join(", ")' <<<"$seed_out")"
    fi
  else
    oss_say "model profile seeding FAILED: $(jq -r '.error // ([.failed[]? | .name] | join(", ") | "no profile seeded: " + .)' <<<"$seed_out" 2>/dev/null || echo 'unparseable output')"
    add_error "model_profile_seed_failed"
    exit 1
  fi
else
  seed_out="$(docker exec -i -w /app \
    -e SMOKE_DATA_DIR="$DATA_DIR" -e SMOKE_MODEL_NAME -e SMOKE_MODEL_ENDPOINT -e SMOKE_MODEL_ID -e SMOKE_MODEL_PROTOCOL \
    "$CONTAINER" node --input-type=module -e "$(cat "$OSS_DIR/seed.mjs")" < "$KEY_PATH" 2>/dev/null | tail -n 1 || true)"
  shred -u "$KEY_PATH" 2>/dev/null || rm -f "$KEY_PATH"
  if jq -e '.ok == true' >/dev/null 2>&1 <<<"$seed_out"; then
    seed_ok=true
    profile_seed="$(jq -cn --arg name "$SMOKE_MODEL_NAME" '{mode: "single-openrouter", order: "priority DESC",
      seeded: [{name: $name, priority: 100}], failed: []}')"
    oss_say "model profile seeded: $(jq -r '.model + " (" + .protocol + ")"' <<<"$seed_out")"
  else
    oss_say "model profile seeding FAILED: $(jq -r '.error // "unknown error"' <<<"$seed_out" 2>/dev/null || echo 'unparseable output')"
    add_error "model_profile_seed_failed"
    exit 1
  fi
fi

step=bounded-scan
persona_args=()
if [[ "$personas_ok" == true ]]; then
  for p in "${OSS_AUTH_PERSONAS[@]}"; do
    [[ -s "$OSS_PERSONA_DIR/$p.json" ]] && persona_args+=(--persona "$p:$OSS_PERSONA_DIR/$p.json")
  done
  persona_args+=(--tier 2)
fi
oss_say "running bounded scan: budget \$$BUDGET_USD / $BUDGET_REQUESTS requests / ${DURATION_MIN}m; origin $OSS_TARGET_ORIGIN only; flags: $FEATURE_FLAGS"
set +e
# Hard wall-clock backstop: the CLI's own --timeout-sec plus 3 min for report export + shutdown. If the
# scan ever stalls (e.g. a leaked listener after "complete"), the VM moves on instead of idling to the
# overall harness timeout; SIGKILL follows 30s after SIGTERM.
timeout -k 30s "$(( DURATION_MIN * 60 + 180 ))s" docker exec -w /app -e KOVO_ALLOW_LOCAL_LAB=1 "${feature_env[@]}" "$CONTAINER" node "${NODE_FLAGS[@]}" \
  scripts/cli.ts scan --local-lab --origin "$OSS_TARGET_ORIGIN" --repo "$REPO_DIR" "${persona_args[@]}" \
  --budget-usd "$BUDGET_USD" --budget-requests "$BUDGET_REQUESTS" --timeout-sec "$(( DURATION_MIN * 60 ))" \
  --fail-on critical --output-dir "$SCAN_OUT" > "$OSS_DIR/cli.log" 2>&1
cli_exit=$?
set -e
if [[ "$cli_exit" -eq 124 || "$cli_exit" -eq 137 ]]; then add_error "scan_hard_timeout (cli exit $cli_exit)"; fi
run_id="$(docker exec "$CONTAINER" cat "$SCAN_OUT/summary.json" 2>/dev/null | jq -r '.runId // empty' 2>/dev/null || true)"
if [[ -n "$run_id" && "$run_id" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
  step=scorecard
  scan="$(docker exec -w /app -e SMOKE_DATA_DIR="$DATA_DIR" -e SMOKE_RUN_ID="$run_id" "$CONTAINER" \
    node --input-type=module -e "$(cat "$OSS_DIR/summary.mjs")" 2>/dev/null | tail -n 1 || true)"
  jq -e 'type == "object"' >/dev/null 2>&1 <<<"$scan" || scan='{}'
  wb="$(docker exec -w /app -e OSS_DATA_DIR="$DATA_DIR" -e OSS_RUN_ID="$run_id" "$CONTAINER" \
    node --input-type=module -e "$(cat "$OSS_DIR/findings.mjs")" 2>/dev/null | tail -n 1 || true)"
  jq -e 'type == "object"' >/dev/null 2>&1 <<<"$wb" || wb='{}'
  oss_say "scan: status=$(jq -r '.status // "unknown"' <<<"$scan") costUsd=$(jq -r '.costUsd // 0' <<<"$scan") endpoints=$(jq -r '.endpointsCount // 0' <<<"$scan") confirmed=$(jq -r '.confirmed_findings | length' <<<"$wb" 2>/dev/null || echo 0)"
else
  run_id=""
  add_error "scan_produced_no_run (cli exit $cli_exit)"
  # Only short [kovo]-prefixed diagnostics, never raw bodies.
  grep -E '^\[kovo\]' "$OSS_DIR/cli.log" | head -n 5 | cut -c1-200 | sed 's/^/[vm] cli: /' >&2 || true
fi
if [[ "$(jq -r '.turnsUsed // 0' <<<"$scan")" != 0 && "$(jq -r '.durableTranscriptTurns // 0' <<<"$scan")" == 0 ]]; then
  add_error "turns_without_durable_transcript"
fi
step=done
EOF
}

run_vm_dogfood() {
  OSS_STEP="stage-vm-scripts"
  vm_ssh 'umask 077; mkdir -p /tmp/oss-dogfood && cat > /tmp/oss-dogfood/driver.sh' < <(vm_driver_sh)
  vm_ssh 'cat > /tmp/oss-dogfood/seed.mjs' < <(seed_profile_js)
  vm_ssh 'cat > /tmp/oss-dogfood/seed-profiles.mjs' < <(oss_seed_profiles_js)
  vm_ssh 'cat > /tmp/oss-dogfood/summary.mjs' < <(summary_js)
  vm_ssh 'cat > /tmp/oss-dogfood/findings.mjs' < <(findings_js)
  if [[ -n "$OSS_LOCAL_TARBALL" ]]; then
    OSS_STEP="load-local-tarball"
    vm_ssh 'cat > /tmp/oss-dogfood/docker-compose.yml' < "$OSS_REPO_ROOT/docker-compose.yml"
    vm_ssh 'cat > /tmp/oss-dogfood/chromium-seccomp.json' < "$OSS_REPO_ROOT/docker/chromium-seccomp.json"
    log "loading $OSS_LOCAL_TARBALL into the VM's Docker (streamed over SSH stdin)"
    vm_ssh 'sudo docker load -q >/dev/null' < "$OSS_LOCAL_TARBALL"
  fi
  if [[ "$OSS_PROFILE_SEED_MODE" == multi-profile ]]; then
    OSS_STEP="transfer-profiles-bundle"
    transfer_profiles_bundle
  else
    OSS_STEP="transfer-key"
    transfer_key
  fi

  OSS_STEP="vm-driver"
  local remote_cmd output rc=0 summary feature_flags
  feature_flags="$(oss_feature_flags)"
  remote_cmd="$(printf 'sudo env SMOKE_MODEL_NAME=%q SMOKE_MODEL_ENDPOINT=%q SMOKE_MODEL_ID=%q SMOKE_MODEL_PROTOCOL=%q bash /tmp/oss-dogfood/driver.sh %q %q %q %q %q %q %q %q %q %q' \
    "OpenRouter $OSS_MODEL_ID" "$MODEL_ENDPOINT" "$OSS_MODEL_ID" "$MODEL_PROTOCOL" \
    "$OSS_REF" "$OSS_KOVO_IMAGE" "$OSS_WORKER_IMAGE" "$OSS_BUDGET_USD" "$OSS_DURATION_MIN" "$OSS_BUDGET_REQUESTS" "$OSS_COMPOSE_BASE_URL" \
    "$OSS_PERSONAS" "${feature_flags:-none}" "$OSS_PROFILE_SEED_MODE")"
  local overall_timeout=$(( OSS_DURATION_MIN * 60 + 3600 ))
  output="$(timeout --kill-after=30 "$overall_timeout" ssh "${SSH_OPTS[@]}" "$VM_USER@127.0.0.1" "$remote_cmd")" || rc=$?
  summary="$(printf '%s\n' "$output" | sed -n 's/^KOVO_OSS_SCORECARD=//p' | tail -n 1)"
  [[ -n "$summary" ]] && jq -e 'type == "object"' >/dev/null 2>&1 <<<"$summary" \
    || die "VM driver produced no structured scorecard (driver exit $rc)."
  OSS_SCORECARD_JSON="$(jq -c --argjson elapsed "$(( SECONDS - OSS_STARTED ))" --arg model "$OSS_MODEL_ID" \
    --argjson ram "$OSS_RAM_MB" --argjson cpus "$OSS_CPUS" \
    "$OSS_FORENSICS_JQ"' | . + {elapsed_s: $elapsed, model: $model, vm: {ram_mb: $ram, cpus: $cpus}}' <<<"$summary")"
  printf '\nOSS Dogfood Scorecard (%s @ %s)\n' "$OSS_TARGET" "$OSS_REF"
  jq '{target, ref, commit_sha, status, spend_usd, phase0_completed, endpoints_count, static_routes_count,
    wb_hypotheses_count, wb_mode, wave2_turns, v9_tool_counts, verify_reject_counts, matrix_sweep, matrix_sweep_details,
    top_rejected_attempts: ((.top_rejected_attempts // [])[:5]), spend_stop_reason, feature_flags, confirmed: (.confirmed_findings | length),
    durable_transcript_turns, personas_seeded, persona_matrix, model_profile_seed, errors}' \
    <<<"$OSS_SCORECARD_JSON"
  if [[ "$rc" -ne 0 ]]; then
    printf 'DOGFOOD: FAIL (driver exit %s)\n' "$rc"
    return 1
  fi
  printf 'DOGFOOD: COMPLETE (full scorecard: %s/scorecard.json)\n' "$OSS_OUT_DIR"
}

# `--host <alias>`: hand the invocation to scripts/remote-lab-exec.sh --run-oss (every other flag forwarded as-is;
# remote-lab-exec.sh validates the alias and allowlists the forwarded flags). No `--host` => returns, local path.
oss_delegate_to_host() {
  local host="" have_host=0 mode="--run-oss"
  local -a fwd=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host) need_value "$1" "${2-}"; host="$2"; have_host=1; shift 2 ;;
      -h|--help|--list-targets) return 0 ;;
      --check-prereqs) mode="--check"; shift ;;
      *) fwd+=("$1"); shift ;;
    esac
  done
  [[ "$have_host" -eq 1 ]] || return 0
  if [[ "$mode" == "--check" ]]; then
    local -a check_fwd=()
    local i
    for (( i = 0; i < ${#fwd[@]}; i++ )); do
      case "${fwd[$i]}" in
        --dry-run) check_fwd+=(--dry-run) ;;
        --target) (( i += 1 )) ;;
        *) usage_error "--check-prereqs --host only takes --target / --dry-run (got ${fwd[$i]})." ;;
      esac
    done
    fwd=("${check_fwd[@]}")
  fi
  exec bash "$OSS_SCRIPT_DIR/remote-lab-exec.sh" --host "$host" "$mode" "${fwd[@]}"
}

main() {
  oss_delegate_to_host "$@"
  parse_args "$@"
  if [[ "$OSS_LIST_TARGETS" -eq 1 ]]; then
    list_targets
    exit 0
  fi
  validate_args

  if [[ "$CHECK_PREREQS_ONLY" -eq 1 ]]; then
    printf 'Prerequisite check (%s):\n' "$OSS_NAME"
    if check_prereqs; then exit 0; fi
    exit 3
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    print_plan
    printf 'Prerequisites (informational in --dry-run):\n'
    check_prereqs || true
    printf 'DRY RUN: no VM booted, no keys read, no out-dir created.\n'
    exit 0
  fi

  printf 'Prerequisite check:\n' >&2
  check_prereqs >&2 || { log "Missing prerequisites; run with --check-prereqs for install hints."; exit 3; }
  command -v jq >/dev/null 2>&1 || { log "jq is required on the host for the scorecard."; exit 3; }
  if [[ "$OSS_PROFILE_SEED_MODE" == multi-profile ]]; then
    oss_prepare_profile_seed
  else
    discover_key_file
    log "openrouter key: using $KEY_FILE (value redacted)"
  fi

  install_traps
  prepare_out_dir
  OSS_STEP="golden-base"
  ensure_base_image
  ensure_docker_base_image
  BOOT_BASE_IMG="$DOCKER_BASE_IMG"
  OSS_STEP="boot-vm"
  boot_vm
  OSS_STEP="wait-vm"
  wait_for_vm
  run_vm_dogfood
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
