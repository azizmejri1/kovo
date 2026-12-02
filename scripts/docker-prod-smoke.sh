#!/usr/bin/env bash
# Hermetic, zero-LLM full-stack E2E smoke for the PRODUCTION `kovo` server image (~30–45s once images
# exist). Shared by `.github/workflows/verify.yml` (docker-and-boundaries) and the pre-tag
# `candidate-smoke` job in `.github/workflows/release.yml`, so a broken container fails before any tag
# or :latest move.
#
# Proves, against locally built images (nothing is pulled or pushed):
#   1. the image is the hardened runtime: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, --omit=dev deps;
#   2. the server boots with docker-compose.yml runtime parity (named /data + /scratch volumes,
#      KOVO_WORKER_SCRATCH_VOLUME, PORT=8000, KOVO_LISTEN_HOST=0.0.0.0, and the compose hardening
#      no-new-privileges:true + seccomp=docker/chromium-seccomp.json + apparmor=unconfined +
#      --cap-drop=ALL + --shm-size=512m) plus /var/run/docker.sock (+ --group-add <socket gid>) and
#      KOVO_WORKER_IMAGE=<worker-image>; `GET /health` returns 200;
#   3. the owner bootstrap handshake works, the SSR homepage `GET /` returns 200 HTML, and EVERY
#      `/assets/*.js` + `/assets/*.css` it references returns 200 with a non-empty body (catches broken
#      Vite client builds);
#   4. the CLI (`scripts/cli.ts --help`) loads its full static import graph under the Node hardening flags;
#   5. the server container can drive Docker over the mounted socket: `docker image inspect <worker-image>`
#      and a `--rm` hardened sibling worker container (UID 10001, --read-only, --network none,
#      --cap-drop ALL, no-new-privileges);
#   6. (E2E, skipped by --quick) a real 0-LLM `kovo scan` inside the production container against a
#      hermetic clean HTTP fixture on a dedicated ephemeral Docker bridge network: exit 0,
#      /data/smoke-out/summary.json `status == "complete"`, report + SARIF written, the CLI SQLite store
#      on /data recorded the run complete with zero failed assignments / failure events, and 0 confirmed
#      or non-informational findings on the clean fixture (informational header baselines such as HSTS
#      stay inconclusive over plain HTTP);
#   7. (E2E) kovo's own LinuxWorkerBackend, running inside the production container, spawns a REAL
#      sibling kovo-worker session (UID 10001, --network none, read-only, cap-drop ALL, scratch volume
#      subpath, no docker.sock), stages + execs inside it, and removes it on close. A 0-LLM scan never
#      opens worker sessions (the source audit + agentic lanes require a model profile), so this drives
#      the exact production spawn primitive directly;
#   8. (E2E, browser-sandbox-e2e) the real "Sign in with browser" capture path
#      (`startInteractiveLoginCapture` -> `launchPlaywrightChromium`) runs inside the hardened production
#      container with KOVO_INSECURE_NO_SANDBOX unset: Chromium launches with `chromiumSandbox: true` (no
#      `--no-sandbox`, renderers in nested PID namespaces), signs in to a hermetic loopback-bridge login
#      fixture via forwarded mouse/keyboard input, captures the session cookie, and exits with zero
#      leftover Chromium or zombie processes. A negative control proves the profile is load-bearing:
#      the same launch under Docker's DEFAULT seccomp profile must fail closed with "No usable sandbox!";
#   9. (E2E) the CLI-written SQLite store on the shared /data volume is served by the production SSR UI:
#      a read-only viewer server (no docker.sock) boots on it and the authenticated `GET /runs/<runId>`
#      returns 200 HTML naming the run. The CLI uses its own store under `--output-dir`, and each store is
#      single-process, so the viewer takes over the store only after the CLI exits.
# The worker's own bridge handshake is covered by scripts/docker-smoke.sh and is not repeated here.
#
# Usage:
#   bash scripts/docker-prod-smoke.sh [--kovo-image <image>] [--worker-image <image>]
#                                     [--boot-timeout <sec>] [--scan-timeout <sec>]
#                                     [--quick] [--dry-run] [--help]
#   newgrp docker -c 'bash scripts/docker-prod-smoke.sh'
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/../docker-compose.yml"
# Chromium user-namespace sandbox seccomp profile referenced by docker-compose.yml (services.kovo).
SECCOMP_PROFILE="$(cd "$SCRIPT_DIR/.." && pwd)/docker/chromium-seccomp.json"

KOVO_IMAGE="kovo-ci-smoke:local"
WORKER_IMAGE="kovo-worker:local"
BOOT_TIMEOUT_SEC=45
SCAN_TIMEOUT_SEC=90
QUICK=0
DRY_RUN=0
NODE_HARDENING_FLAGS=(
  --disable-proto=delete
  --enable-experimental-regexp-engine-on-excessive-backtracks
  --regexp-backtracks-before-fallback=10000
)
# The server allowlists Host 127.0.0.1:<PORT>; curl reaches the ephemeral host port via --connect-to.
CONTAINER_PORT=8000
FIXTURE_ALIAS="kovo-smoke-fixture"
FIXTURE_PORT=8080
LOGIN_ALIAS="kovo-smoke-login"
LOGIN_PORT=8081
LOGIN_USER="kovo-smoke"
SMOKE_OUT="/data/smoke-out"

usage() {
  cat <<'EOF'
Usage: bash scripts/docker-prod-smoke.sh [options]

Hermetic, zero-LLM full-stack E2E smoke for the production kovo server image.

Options:
  --kovo-image <image>     Production kovo server image to boot (default: kovo-ci-smoke:local)
  --worker-image <image>   kovo-worker image for KOVO_WORKER_IMAGE + sibling spawn (default: kovo-worker:local)
  --boot-timeout <sec>     Max seconds to wait for GET /health == 200 (default: 45)
  --scan-timeout <sec>     `kovo scan --timeout-sec` for the 0-LLM E2E scan (default: 90)
  --quick                  Skip the E2E legs (fixture scan, real worker session, browser-sandbox-e2e,
                           SSR run viewer)
  --dry-run                Print the smoke plan and exit without touching Docker
  -h, --help               Show this help message
EOF
}

fail() {
  echo "DOCKER PROD SMOKE FAIL: $*" >&2
  exit 1
}

say() {
  echo "docker-prod-smoke: $*"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kovo-image)
      [[ $# -ge 2 ]] || { usage >&2; fail "--kovo-image requires a value"; }
      KOVO_IMAGE="$2"; shift 2 ;;
    --worker-image)
      [[ $# -ge 2 ]] || { usage >&2; fail "--worker-image requires a value"; }
      WORKER_IMAGE="$2"; shift 2 ;;
    --boot-timeout)
      [[ $# -ge 2 ]] || { usage >&2; fail "--boot-timeout requires a value"; }
      BOOT_TIMEOUT_SEC="$2"; shift 2 ;;
    --scan-timeout)
      [[ $# -ge 2 ]] || { usage >&2; fail "--scan-timeout requires a value"; }
      SCAN_TIMEOUT_SEC="$2"; shift 2 ;;
    --quick) QUICK=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown argument: $1" ;;
  esac
done

IMAGE_RE='^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$'
[[ "$KOVO_IMAGE" =~ $IMAGE_RE ]] || fail "invalid --kovo-image reference: $KOVO_IMAGE"
[[ "$WORKER_IMAGE" =~ $IMAGE_RE ]] || fail "invalid --worker-image reference: $WORKER_IMAGE"
[[ "$BOOT_TIMEOUT_SEC" =~ ^[1-9][0-9]{0,3}$ ]] || fail "--boot-timeout must be a positive integer (seconds)"
# Mirrors scripts/cli.ts `--timeout-sec` bounds (5..14400); the smoke caps it at 600s.
[[ "$SCAN_TIMEOUT_SEC" =~ ^[1-9][0-9]{0,2}$ ]] && (( SCAN_TIMEOUT_SEC >= 5 && SCAN_TIMEOUT_SEC <= 600 )) \
  || fail "--scan-timeout must be an integer between 5 and 600 (seconds)"

RUN_ID="kovo-prod-smoke-$$-${RANDOM}"
CONTAINER="$RUN_ID"
VIEWER="${RUN_ID}-viewer"
FIXTURE="${RUN_ID}-fixture"
LOGIN_FIXTURE="${RUN_ID}-login"
NO_SANDBOX_PROBE="${RUN_ID}-default-seccomp"
NETWORK="${RUN_ID}-net"
DATA_VOLUME="${RUN_ID}-data"
SCRATCH_VOLUME="${RUN_ID}-scratch"
LABEL_KEY="kovo.ci-prod-smoke"
LABEL="${LABEL_KEY}=${RUN_ID}"

# docker-compose.yml services.kovo hardening (security_opt + cap_drop + shm_size + init), applied verbatim.
KOVO_HARDENING=(
  --security-opt no-new-privileges:true
  --security-opt "seccomp=${SECCOMP_PROFILE}"
  --security-opt apparmor=unconfined
  --cap-drop=ALL
  --shm-size=512m
  --init
)

if [[ "$DRY_RUN" -eq 1 ]]; then
  e2e_mode="enabled"
  [[ "$QUICK" -eq 1 ]] && e2e_mode="skipped (--quick)"
  cat <<EOF
Docker prod smoke plan
  kovo image:     $KOVO_IMAGE
  worker image:   $WORKER_IMAGE
  container:      $CONTAINER (label $LABEL)
  network:        $NETWORK (ephemeral bridge)
  volumes:        $DATA_VOLUME -> /data, $SCRATCH_VOLUME -> /scratch
  boot timeout:   ${BOOT_TIMEOUT_SEC}s
  scan timeout:   ${SCAN_TIMEOUT_SEC}s
  e2e legs:       $e2e_mode
  1. Assert image config: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, no dev deps (--omit=dev).
  2. docker run -d --network $NETWORK -v $DATA_VOLUME:/data -v $SCRATCH_VOLUME:/scratch
       -v /var/run/docker.sock:/var/run/docker.sock --group-add <socket gid>
       ${KOVO_HARDENING[*]}
       -e KOVO_WORKER_IMAGE=$WORKER_IMAGE -e KOVO_WORKER_SCRATCH_VOLUME=$SCRATCH_VOLUME
       -e PORT=$CONTAINER_PORT -e KOVO_LISTEN_HOST=0.0.0.0 -p 127.0.0.1::$CONTAINER_PORT $KOVO_IMAGE
  3. docker-compose.yml runtime parity: /data, /scratch, KOVO_WORKER_SCRATCH_VOLUME, docker.sock,
       PORT=8000, KOVO_LISTEN_HOST=0.0.0.0, USER 10001, security_opt (no-new-privileges, seccomp
       profile content, apparmor=unconfined), cap_drop ALL, shm_size 512m; PID 1 runs seccomp-filtered
       with NoNewPrivs=1 and an empty capability bounding set; init: true (orphans are reaped).
  4. Poll GET /health until 200 (fail fast with sanitized last 25 log lines).
  5. Bootstrap handshake (secret read via docker exec, never printed), GET / == 200 HTML, and every
       referenced /assets/*.js + /assets/*.css == 200 non-empty.
  6. docker exec: node ${NODE_HARDENING_FLAGS[*]} scripts/cli.ts --help
  7. docker exec: docker image inspect $WORKER_IMAGE + --rm hardened sibling worker container.
  8. [e2e] Clean HTTP fixture $FIXTURE (alias $FIXTURE_ALIAS:$FIXTURE_PORT on $NETWORK), then
       docker exec: node ${NODE_HARDENING_FLAGS[*]} scripts/cli.ts scan --local-lab
       --origin http://$FIXTURE_ALIAS:$FIXTURE_PORT --timeout-sec $SCAN_TIMEOUT_SEC --output-dir $SMOKE_OUT
       => exit 0, summary.json complete, SQLite run complete, 0 confirmed findings.
  9. [e2e] kovo LinuxWorkerBackend.openSession inside the container spawns a real $WORKER_IMAGE
       sibling (UID 10001, --network none, read-only, scratch volume), stage + exec, close.
 10. [e2e] browser-sandbox-e2e: login fixture $LOGIN_FIXTURE ($LOGIN_ALIAS:$LOGIN_PORT on $NETWORK), then
       docker exec (KOVO_INSECURE_NO_SANDBOX unset): startInteractiveLoginCapture launches Chromium with
       chromiumSandbox: true (no --no-sandbox, renderers in nested PID namespaces), signs in via forwarded
       mouse/keyboard input, captures the session cookie, closes with zero Chromium/zombie processes left.
       Negative control: the same launch under Docker's default seccomp fails with "No usable sandbox!".
 11. [e2e] Read-only viewer server on $SMOKE_OUT/data: authenticated GET /runs/<runId> == 200.
 12. Assert server still running with zero restarts; trap removes containers, kovo-spawned workers,
       network, volumes, and temp dir.
DRY RUN: no containers started.
EOF
  exit 0
fi

WORKDIR=""
ASSIGNMENT_ID=""
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  docker rm -f "$CONTAINER" "$VIEWER" "$FIXTURE" "$LOGIN_FIXTURE" "$NO_SANDBOX_PROBE" >/dev/null 2>&1 || true
  local leftovers
  leftovers="$( {
    docker ps -aq --filter "label=${LABEL}"
    [[ -n "$ASSIGNMENT_ID" ]] && docker ps -aq --filter "label=dev.kovo.assignment=${ASSIGNMENT_ID}"
    docker ps -aq --filter "volume=${SCRATCH_VOLUME}"
    docker ps -aq --filter "volume=${DATA_VOLUME}"
    docker ps -aq --filter "network=${NETWORK}"
  } 2>/dev/null | sort -u || true)"
  if [[ -n "$leftovers" ]]; then
    # shellcheck disable=SC2086
    docker rm -f $leftovers >/dev/null 2>&1 || true
  fi
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker volume rm -f "$DATA_VOLUME" "$SCRATCH_VOLUME" >/dev/null 2>&1 || true
  if [[ -n "$WORKDIR" && -d "$WORKDIR" ]]; then
    rm -rf -- "$WORKDIR"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Prints at most 25 sanitized, truncated lines of server logs: URLs (the bootstrap URL carries the
# owner secret), credential-like assignments, bearer values, and long token-like runs are redacted.
sanitize_stream() {
  tr -d '\r' \
    | sed -E \
        -e 's#[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]"<>]+#<url>#g' \
        -e 's#(bearer|basic)[[:space:]]+[^[:space:]]+#\1 <redacted>#Ig' \
        -e 's#((authorization|token|secret|password|passwd|api[_-]?key|cookie|bootstrap)["]?[[:space:]]*[:=][[:space:]]*)[^[:space:],;&]+#\1<redacted>#Ig' \
        -e 's#[A-Za-z0-9_+/=-]{32,}#<redacted>#g' \
    | tr -cd '[:print:]\n' \
    | cut -c1-200 \
    | sed 's/^/  | /' || true
}

sanitized_logs() {
  docker logs --tail 25 "${1:-$CONTAINER}" 2>&1 | sanitize_stream
}

fail_with_logs() {
  echo "DOCKER PROD SMOKE FAIL: $*" >&2
  echo "docker-prod-smoke: last 25 server log lines (sanitized):" >&2
  sanitized_logs "$CONTAINER" >&2
  exit 1
}

container_state() {
  docker inspect -f '{{.State.Status}}' "${1:-$CONTAINER}" 2>/dev/null || echo missing
}

# resolve_host_port <container> -> prints the published 127.0.0.1 host port for $CONTAINER_PORT.
resolve_host_port() {
  local name="$1" port=""
  for _ in 1 2 3 4 5; do
    port="$(docker port "$name" "${CONTAINER_PORT}/tcp" 2>/dev/null | sed -nE 's/^127\.0\.0\.1:([0-9]+)$/\1/p' | head -n 1 || true)"
    [[ -n "$port" ]] && break
    sleep 0.2
  done
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  printf '%s' "$port"
}

# wait_healthy <container> <host-port> <label>
wait_healthy() {
  local name="$1" port="$2" label="$3" code="" state exit_code deadline
  deadline=$(( $(date +%s) + BOOT_TIMEOUT_SEC ))
  while :; do
    state="$(container_state "$name")"
    if [[ "$state" != "running" ]]; then
      exit_code="$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null || echo '?')"
      echo "DOCKER PROD SMOKE FAIL: $label container is '$state' (exit $exit_code) before GET /health returned 200." >&2
      sanitized_logs "$name" >&2
      exit 1
    fi
    code="$(curl -sS --max-time 10 --connect-to "127.0.0.1:${CONTAINER_PORT}:127.0.0.1:${port}" \
      -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null || true)"
    [[ "$code" == "200" ]] && return 0
    if (( $(date +%s) >= deadline )); then
      echo "DOCKER PROD SMOKE FAIL: $label GET /health did not return 200 within ${BOOT_TIMEOUT_SEC}s (last: ${code:-none})." >&2
      sanitized_logs "$name" >&2
      exit 1
    fi
    sleep 0.5
  done
}

# bootstrap_login <container> <bootstrap-file-in-container> <host-port> <cookie-jar>
# The secret is a throwaway for an ephemeral container; it is never echoed and reaches curl via a
# config file on stdin (not argv).
bootstrap_login() {
  local name="$1" secret_path="$2" port="$3" jar="$4" secret code
  secret="$(docker exec "$name" cat "$secret_path" 2>/dev/null || true)"
  [[ "$secret" =~ ^[0-9a-f]{64}$ ]] || return 1
  code="$(printf 'url = "%s/?bootstrap=%s"\n' "$BASE_URL" "$secret" \
    | curl -sS --max-time 10 --connect-to "127.0.0.1:${CONTAINER_PORT}:127.0.0.1:${port}" \
        -K - -c "$jar" -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
  unset secret
  [[ "$code" == "303" ]]
}

START_TS="$(date +%s)"

command -v docker >/dev/null 2>&1 || fail "docker CLI not found in PATH."
command -v curl >/dev/null 2>&1 || fail "curl not found in PATH."
docker info >/dev/null 2>&1 \
  || fail "Docker daemon is not reachable. Run under: newgrp docker -c 'bash scripts/docker-prod-smoke.sh'"
docker image inspect "$KOVO_IMAGE" >/dev/null 2>&1 \
  || fail "kovo image '$KOVO_IMAGE' not found locally. Build it with: docker build -t $KOVO_IMAGE ."
docker image inspect "$WORKER_IMAGE" >/dev/null 2>&1 \
  || fail "worker image '$WORKER_IMAGE' not found locally. Build it with: npm run worker:build"
[[ -S /var/run/docker.sock ]] || fail "/var/run/docker.sock is not a socket on this host."
[[ -f "$COMPOSE_FILE" ]] || fail "docker-compose.yml not found next to scripts/ ($COMPOSE_FILE)."
[[ -f "$SECCOMP_PROFILE" ]] || fail "docker/chromium-seccomp.json not found ($SECCOMP_PROFILE)."
SOCK_GID="$(stat -c '%g' /var/run/docker.sock)"
[[ "$SOCK_GID" =~ ^[0-9]+$ ]] || fail "could not resolve docker socket GID."

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-prod-smoke.XXXXXX")"
chmod 700 "$WORKDIR"
BASE_URL="http://127.0.0.1:${CONTAINER_PORT}"

# --- 1. Hardened image config --------------------------------------------------------------
say "checking hardened image config of $KOVO_IMAGE..."
image_user="$(docker image inspect -f '{{.Config.User}}' "$KOVO_IMAGE")"
[[ "$image_user" == "10001:10001" || "$image_user" == "10001" ]] \
  || fail "image '$KOVO_IMAGE' must run as USER 10001 (got '${image_user:-root}')."
docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$KOVO_IMAGE" \
  | grep -qx 'KOVO_REQUIRE_HARDENED_NODE=1' \
  || fail "image '$KOVO_IMAGE' must set KOVO_REQUIRE_HARDENED_NODE=1."

# --- 2. Boot the production server with docker-compose.yml runtime parity -------------------
# Named /data + /scratch volumes, KOVO_WORKER_SCRATCH_VOLUME, and the security_opt/cap_drop/shm_size
# hardening (KOVO_HARDENING) mirror docker-compose.yml's default mode. Divergences (intentional, for a
# hermetic smoke): the socket is mounted directly instead of via the docker-socket-proxy sidecar, and
# KOVO_WORKER_AUTO_PULL=0 so nothing is ever pulled.
docker network create --driver bridge --label "$LABEL" "$NETWORK" >/dev/null \
  || fail "could not create ephemeral bridge network '$NETWORK'."
docker volume create --label "$LABEL" "$DATA_VOLUME" >/dev/null \
  && docker volume create --label "$LABEL" "$SCRATCH_VOLUME" >/dev/null \
  || fail "could not create ephemeral /data + /scratch volumes."

say "booting $KOVO_IMAGE (docker.sock mounted, --group-add $SOCK_GID, KOVO_WORKER_IMAGE=$WORKER_IMAGE, compose hardening + chromium-seccomp.json)..."
docker run -d --name "$CONTAINER" --label "$LABEL" --restart no \
  --network "$NETWORK" \
  "${KOVO_HARDENING[@]}" \
  -p "127.0.0.1::${CONTAINER_PORT}" \
  -v "$DATA_VOLUME:/data" -v "$SCRATCH_VOLUME:/scratch" \
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$SOCK_GID" \
  -e PORT="$CONTAINER_PORT" \
  -e KOVO_LISTEN_HOST=0.0.0.0 \
  -e KOVO_DATA_DIR=/data \
  -e KOVO_CONTAINER_SCRATCH_DIR=/scratch \
  -e KOVO_WORKER_SCRATCH_VOLUME="$SCRATCH_VOLUME" \
  -e KOVO_WORKER_IMAGE="$WORKER_IMAGE" \
  -e KOVO_WORKER_AUTO_PULL=0 \
  "$KOVO_IMAGE" >/dev/null \
  || fail "docker run failed for '$KOVO_IMAGE'."

# --- 3. docker-compose.yml runtime parity ---------------------------------------------------
# Extract the `kovo:` service block (dependency-free: no yq/PyYAML) and require every runtime knob
# this smoke relies on to still be declared there, then prove the booted container matches it.
compose_kovo="$(awk '
  /^services:/ { in_services = 1; next }
  in_services && /^[^[:space:]#]/ { in_services = 0 }
  in_services && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { in_kovo = ($1 == "kovo:"); next }
  in_kovo { print }
' "$COMPOSE_FILE")"
[[ -n "$compose_kovo" ]] || fail "docker-compose.yml has no services.kovo block."
for needle in \
  'PORT: "8000"' \
  'KOVO_LISTEN_HOST: "0.0.0.0"' \
  'KOVO_DATA_DIR: /data' \
  'KOVO_CONTAINER_SCRATCH_DIR: /scratch' \
  'KOVO_WORKER_SCRATCH_VOLUME: ' \
  '- kovo_data:/data' \
  '- kovo_scratch:/scratch' \
  ':8000"'; do
  grep -qF -- "$needle" <<<"$compose_kovo" \
    || fail "docker-compose.yml services.kovo drifted: missing '$needle' (update this smoke in lockstep)."
done
grep -qF -- '- /var/run/docker.sock:/var/run/docker.sock' "$COMPOSE_FILE" \
  || fail "docker-compose.yml no longer mounts /var/run/docker.sock (update this smoke in lockstep)."
# Hardening parity: services.kovo security_opt / cap_drop / shm_size must equal KOVO_HARDENING.
compose_kovo_code="$(grep -v '^[[:space:]]*#' <<<"$compose_kovo")"
for needle in \
  '- no-new-privileges:true' \
  '- seccomp=./docker/chromium-seccomp.json' \
  '- apparmor=unconfined' \
  'shm_size: 512m' \
  'init: true'; do
  grep -qF -- "$needle" <<<"$compose_kovo_code" \
    || fail "docker-compose.yml services.kovo hardening drifted: missing '$needle' (update this smoke in lockstep)."
done
grep -A1 -E '^    cap_drop:[[:space:]]*$' <<<"$compose_kovo_code" | grep -qE '^      - ALL[[:space:]]*$' \
  || fail "docker-compose.yml services.kovo must declare cap_drop: [ALL]."
if grep -qiE 'unconfined.*seccomp|seccomp[=:]unconfined|privileged:|cap_add:|SYS_ADMIN|no-sandbox|KOVO_INSECURE_NO_SANDBOX' <<<"$compose_kovo_code"; then
  fail "docker-compose.yml services.kovo must not use seccomp=unconfined, privileged, cap_add, CAP_SYS_ADMIN, or --no-sandbox."
fi

container_env="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$CONTAINER")"
for kv in "PORT=${CONTAINER_PORT}" 'KOVO_LISTEN_HOST=0.0.0.0' 'KOVO_DATA_DIR=/data' \
  'KOVO_CONTAINER_SCRATCH_DIR=/scratch' "KOVO_WORKER_SCRATCH_VOLUME=${SCRATCH_VOLUME}" \
  "KOVO_WORKER_IMAGE=${WORKER_IMAGE}" 'KOVO_REQUIRE_HARDENED_NODE=1'; do
  grep -qxF -- "$kv" <<<"$container_env" || fail "server container env is missing '$kv' (compose parity)."
done
container_mounts="$(docker inspect -f '{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{println}}{{end}}' "$CONTAINER")"
grep -qxF -- "volume ${DATA_VOLUME} /data" <<<"$container_mounts" || fail "/data is not the named data volume (compose parity)."
grep -qxF -- "volume ${SCRATCH_VOLUME} /scratch" <<<"$container_mounts" || fail "/scratch is not the named scratch volume (compose parity)."
grep -qE -- '^bind +/var/run/docker\.sock$' <<<"$container_mounts" || fail "/var/run/docker.sock is not bind-mounted (compose parity)."
container_user="$(docker inspect -f '{{.Config.User}}' "$CONTAINER")"
[[ "$container_user" == "10001:10001" || "$container_user" == "10001" ]] \
  || fail "server container must run as USER 10001 (got '${container_user:-root}')."
host_cfg="$(docker inspect -f '{{json .HostConfig.CapDrop}} {{json .HostConfig.CapAdd}} {{.HostConfig.ShmSize}} {{.HostConfig.Privileged}} {{json .HostConfig.Init}}' "$CONTAINER")"
[[ "$host_cfg" == '["ALL"] null 536870912 false true' ]] \
  || fail "server container hardening drifted (CapDrop CapAdd ShmSize Privileged Init = $host_cfg; expected [\"ALL\"] null 536870912 false true)."
# The applied seccomp profile must be byte-for-byte (key-order-insensitive) docker/chromium-seccomp.json.
if ! seccomp_check="$( { docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$CONTAINER"; cat "$SECCOMP_PROFILE"; } \
  | docker exec -i "$CONTAINER" node -e '
    const raw = require("node:fs").readFileSync(0, "utf8")
    const nl = raw.indexOf("\n")
    const opts = JSON.parse(raw.slice(0, nl)) || []
    const profile = JSON.parse(raw.slice(nl + 1))
    const fail = msg => { console.log("FAIL " + msg); process.exit(1) }
    const canon = v => Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
      : v && typeof v === "object" ? "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"
      : JSON.stringify(v)
    for (const o of ["no-new-privileges:true", "apparmor=unconfined"]) if (!opts.includes(o)) fail("missing security_opt " + o)
    const sec = opts.filter(o => o.startsWith("seccomp="))
    if (sec.length !== 1 || sec[0] === "seccomp=unconfined") fail("expected exactly one custom seccomp profile")
    if (canon(JSON.parse(sec[0].slice("seccomp=".length))) !== canon(profile)) fail("applied seccomp profile differs from docker/chromium-seccomp.json")
    console.log("ok")
  ' 2>&1)"; then
  fail "server container security_opt drifted: $(grep -m1 '^FAIL' <<<"$seccomp_check" || tail -n 1 <<<"$seccomp_check")"
fi
# Kernel view of PID 1 (docker-init): seccomp filter mode, no_new_privs, empty capability bounding set.
proc_status="$(docker exec "$CONTAINER" grep -E '^(Seccomp|NoNewPrivs|CapBnd|CapEff):' /proc/1/status | tr -s '\t ' ' ')"
for kv in 'Seccomp: 2' 'NoNewPrivs: 1' 'CapBnd: 0000000000000000' 'CapEff: 0000000000000000'; do
  grep -qxF -- "$kv" <<<"$proc_status" || fail "server PID 1 is not hardened: expected '$kv' in /proc/1/status."
done
say "docker-compose.yml runtime parity OK (/data, /scratch, KOVO_WORKER_SCRATCH_VOLUME, docker.sock, PORT=8000, 0.0.0.0, USER 10001, no-new-privileges + chromium-seccomp.json + apparmor=unconfined, cap_drop ALL, shm 512m, init)"

# --- 4. Health ------------------------------------------------------------------------------
HOST_PORT="$(resolve_host_port "$CONTAINER")" || fail_with_logs "could not resolve the published loopback port."
CURL=(curl -sS --max-time 10 --connect-to "127.0.0.1:${CONTAINER_PORT}:127.0.0.1:${HOST_PORT}")
wait_healthy "$CONTAINER" "$HOST_PORT" "server"
say "GET /health -> 200 ($(( $(date +%s) - START_TS ))s)"

container_uid="$(docker exec "$CONTAINER" id -u)"
[[ "$container_uid" == "10001" ]] || fail_with_logs "server process must run as UID 10001 (got '$container_uid')."
# `npm ci --omit=dev` skips exactly the lockfile entries flagged `"dev": true`; none may be installed.
if ! dev_check="$(docker exec -w /app "$CONTAINER" node -e '
  const fs = require("node:fs");
  const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8"));
  const dev = Object.entries(lock.packages || {}).filter(([k, v]) => k && v && v.dev === true);
  const present = dev.map(([k]) => k).filter(k => fs.existsSync(k));
  if (dev.length === 0) { console.log("no dev entries in package-lock.json"); process.exit(1); }
  if (present.length) { console.log("dev packages installed: " + present.slice(0, 5).join(", ")); process.exit(1); }
  console.log(dev.length);
' 2>&1)"; then
  fail "runtime image is not an --omit=dev install ($(printf '%s' "$dev_check" | head -n 1 | cut -c1-200))."
fi
say "--omit=dev runtime OK ($dev_check dev-only lockfile packages absent)"

# --- 5. Owner bootstrap handshake + SSR homepage + static client assets ---------------------
COOKIE_JAR="$WORKDIR/cookies.txt"
bootstrap_login "$CONTAINER" /data/bootstrap "$HOST_PORT" "$COOKIE_JAR" \
  || fail_with_logs "bootstrap handshake failed (expected a well-formed /data/bootstrap secret and HTTP 303)."

HOME_HTML="$WORKDIR/home.html"
ui_code="$("${CURL[@]}" -b "$COOKIE_JAR" -o "$HOME_HTML" -w '%{http_code}' "${BASE_URL}/" 2>/dev/null || true)"
[[ "$ui_code" == "200" ]] || fail_with_logs "GET / returned HTTP ${ui_code:-none} (expected 200)."
[[ -s "$HOME_HTML" ]] || fail_with_logs "GET / returned an empty body."
grep -qi '<html' "$HOME_HTML" || fail_with_logs "GET / did not return an HTML document."
say "GET / -> 200 ($(wc -c <"$HOME_HTML" | tr -d ' ') bytes of HTML)"

# Every hashed Vite asset the SSR shell references must be served (catches broken client builds).
mapfile -t ASSETS < <(grep -oE '/assets/[A-Za-z0-9._-]+\.(js|css)' "$HOME_HTML" | sort -u | head -n 64)
js_count=0
css_count=0
for asset in "${ASSETS[@]}"; do
  case "$asset" in
    *.js) js_count=$((js_count + 1)) ;;
    *.css) css_count=$((css_count + 1)) ;;
  esac
done
(( js_count >= 1 )) || fail_with_logs "GET / HTML references no /assets/*.js bundle (broken client build?)."
(( css_count >= 1 )) || fail_with_logs "GET / HTML references no /assets/*.css stylesheet (broken client build?)."
ASSET_BODY="$WORKDIR/asset.bin"
for asset in "${ASSETS[@]}"; do
  rm -f "$ASSET_BODY"
  asset_code="$("${CURL[@]}" -b "$COOKIE_JAR" -o "$ASSET_BODY" -w '%{http_code}' "${BASE_URL}${asset}" 2>/dev/null || true)"
  [[ "$asset_code" == "200" ]] || fail_with_logs "GET $asset returned HTTP ${asset_code:-none} (expected 200)."
  [[ -s "$ASSET_BODY" ]] || fail_with_logs "GET $asset returned an empty body."
done
say "static client assets OK (${js_count} js + ${css_count} css referenced by GET /, all 200 non-empty)"

# --- 6. Hardened CLI sanity (loads the full runtime import graph under --omit=dev) ---------
if ! cli_out="$(timeout 60 docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts --help 2>&1)"; then
  printf '%s\n' "$cli_out" | grep -E '^\[kovo\]|Error' | head -n 5 | cut -c1-200 >&2 || true
  fail "'scripts/cli.ts --help' exited non-zero inside the container."
fi
grep -q 'Exit Codes:' <<<"$cli_out" || fail "'scripts/cli.ts --help' did not print the usage text."
say "kovo CLI --help OK"

# --- 7. Container -> host docker socket -> sibling worker ---------------------------------
docker exec "$CONTAINER" docker version --format '{{.Server.Version}}' >/dev/null 2>&1 \
  || fail_with_logs "server container (UID 10001) cannot reach the Docker daemon over /var/run/docker.sock."
docker exec "$CONTAINER" docker image inspect "$WORKER_IMAGE" >/dev/null 2>&1 \
  || fail_with_logs "server container cannot see worker image '$WORKER_IMAGE' over the mounted socket."
container_worker_image="$(docker exec "$CONTAINER" printenv KOVO_WORKER_IMAGE || true)"
[[ "$container_worker_image" == "$WORKER_IMAGE" ]] \
  || fail "KOVO_WORKER_IMAGE inside the server container is '$container_worker_image' (expected '$WORKER_IMAGE')."

SIBLING_MARKER="KOVO_PROD_SMOKE_SIBLING_OK"
if ! sibling_out="$(timeout 60 docker exec "$CONTAINER" docker run --rm --label "$LABEL" \
  --user 10001:10001 --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint node "$WORKER_IMAGE" -e '
    const fs = require("node:fs");
    if (process.getuid() !== 10001) throw new Error("worker uid " + process.getuid());
    fs.accessSync("/opt/kovo-worker/bridge.ts", fs.constants.R_OK);
    console.log(process.argv[1] + " uid=" + process.getuid());
  ' "$SIBLING_MARKER" 2>&1)"; then
  printf '%s\n' "$sibling_out" | tail -n 5 | cut -c1-200 >&2 || true
  fail "server container failed to spawn a --rm sibling '$WORKER_IMAGE' container."
fi
grep -q "^${SIBLING_MARKER} uid=10001$" <<<"$sibling_out" \
  || fail "sibling worker container did not report the expected marker."
say "sibling worker spawned via mounted docker.sock (UID 10001, --network none, --read-only)"

if [[ "$QUICK" -eq 0 ]]; then
  # --- 8. Real 0-LLM `kovo scan` against a hermetic clean fixture ---------------------------
  # Zero-dependency Node HTTP fixture, run from the kovo image itself (hardened: UID 10001, read-only,
  # cap-drop ALL) on the ephemeral bridge network; only the kovo container shares that network.
  # Worker containers stay --network none by design and never reach the fixture directly.
  say "starting clean HTTP fixture $FIXTURE_ALIAS:$FIXTURE_PORT on $NETWORK..."
  docker run -d --name "$FIXTURE" --label "$LABEL" --restart no \
    --network "$NETWORK" --network-alias "$FIXTURE_ALIAS" \
    --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint node "$KOVO_IMAGE" -e '
const http = require("node:http")
const port = Number(process.argv[1])
const headers = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src '"'"'none'"'"'; frame-ancestors '"'"'none'"'"'; base-uri '"'"'none'"'"'; form-action '"'"'none'"'"'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
}
const page = title => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><a href="/about">About</a></body></html>`
http.createServer((req, res) => {
  const path = new URL(req.url, "http://fixture").pathname
  if (req.method !== "GET" && req.method !== "HEAD") { res.writeHead(405, { ...headers, allow: "GET, HEAD" }); return res.end() }
  if (path === "/health") { res.writeHead(200, { ...headers, "content-type": "text/plain" }); return res.end("ok") }
  if (path === "/" || path === "/about") { res.writeHead(200, headers); return res.end(page(path === "/" ? "Smoke Home" : "About")) }
  res.writeHead(404, { ...headers, "content-type": "text/plain" })
  res.end("not found")
}).listen(port, "0.0.0.0")
' "$FIXTURE_PORT" >/dev/null || fail "could not start the HTTP fixture container."

  fixture_ready=0
  for _ in $(seq 1 40); do
    if docker exec "$CONTAINER" node -e '
      fetch(process.argv[1], { signal: AbortSignal.timeout(2000) })
        .then(r => process.exit(r.status === 200 ? 0 : 1), () => process.exit(1))
    ' "http://${FIXTURE_ALIAS}:${FIXTURE_PORT}/health" >/dev/null 2>&1; then
      fixture_ready=1
      break
    fi
    sleep 0.25
  done
  [[ "$fixture_ready" -eq 1 ]] || fail "kovo container cannot reach the fixture at ${FIXTURE_ALIAS}:${FIXTURE_PORT} on $NETWORK."

  # No model profile exists in this fresh store, so Execution runs its deterministic zero-LLM floor.
  # KOVO_ALLOW_LOCAL_LAB=1 is scoped to this CLI process only (http/port origin on a private bridge).
  say "running 0-LLM kovo scan --local-lab --origin http://${FIXTURE_ALIAS}:${FIXTURE_PORT} inside the production container..."
  SCAN_LOG="$WORKDIR/scan.log"
  scan_started="$(date +%s)"
  set +e
  timeout $(( SCAN_TIMEOUT_SEC + 60 )) docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w /app "$CONTAINER" \
    node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts scan --local-lab \
      --origin "http://${FIXTURE_ALIAS}:${FIXTURE_PORT}" \
      --timeout-sec "$SCAN_TIMEOUT_SEC" \
      --output-dir "$SMOKE_OUT" >"$SCAN_LOG" 2>&1
  scan_rc=$?
  set -e
  if [[ "$scan_rc" -ne 0 ]]; then
    echo "docker-prod-smoke: kovo scan output (sanitized, last 15 lines):" >&2
    tail -n 15 "$SCAN_LOG" | sanitize_stream >&2
    fail_with_logs "0-LLM kovo scan exited $scan_rc (expected 0 on the clean fixture)."
  fi

  # Structured checks run inside the container (summary.json + SQLite are mode 0600, UID 10001).
  if ! scan_check="$(docker exec -w /app "$CONTAINER" node -e '
    const fs = require("node:fs")
    const path = require("node:path")
    const { DatabaseSync } = require("node:sqlite")
    const out = process.argv[1]
    const fail = msg => { console.log("FAIL " + msg); process.exit(1) }
    const summaryPath = path.join(out, "summary.json")
    if (!fs.existsSync(summaryPath)) fail("summary.json was not written")
    const s = JSON.parse(fs.readFileSync(summaryPath, "utf8"))
    if (!/^[0-9a-f-]{36}$/.test(String(s.runId))) fail("summary.json runId is not a UUID")
    if (s.status !== "complete") fail("summary.json status=" + s.status + " (expected complete)")
    if (s.exitCode !== 0) fail("summary.json exitCode=" + s.exitCode)
    if (s.confirmedCount !== 0) fail("confirmedCount=" + s.confirmedCount + " on the clean fixture (false positive)")
    if (!s.sarifPath || !fs.statSync(s.sarifPath).size) fail("SARIF report missing or empty")
    const sarif = JSON.parse(fs.readFileSync(s.sarifPath, "utf8"))
    if (sarif.version !== "2.1.0") fail("SARIF version=" + sarif.version)
    const reports = fs.readdirSync(out).filter(f => /^kovo-report-.*\.md$/.test(f))
    if (reports.length < 1) fail("Markdown report missing")
    const db = new DatabaseSync(path.join(out, "data", "kovo.sqlite"), { readOnly: true })
    const run = db.prepare("SELECT status, phase FROM runs WHERE id = ?").get(s.runId)
    if (!run) fail("SQLite store has no row for runId")
    if (run.status !== "complete") fail("SQLite run status=" + run.status)
    const journal = db.prepare("PRAGMA journal_mode").get().journal_mode
    const assignments = db.prepare("SELECT status, COUNT(*) AS n FROM assignments WHERE run_id = ? GROUP BY status").all(s.runId)
    const total = assignments.reduce((a, r) => a + r.n, 0)
    const notComplete = assignments.filter(r => r.status !== "complete").map(r => r.status + "=" + r.n)
    if (total < 1) fail("SQLite recorded zero assignments for the run")
    if (notComplete.length) fail("non-complete assignments: " + notComplete.join(","))
    const failures = db.prepare("SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND (kind LIKE ? OR kind LIKE ? OR kind LIKE ?)").get(s.runId, "%.failed", "%crash%", "%.error").n
    if (failures) fail(failures + " failure/crash events recorded")
    const findings = db.prepare("SELECT status, severity FROM findings WHERE run_id = ?").all(s.runId)
    const confirmed = findings.filter(f => f.status === "confirmed" || f.status === "static_verified").length
    const actionable = findings.filter(f => f.severity !== "informational" && f.status !== "dismissed").length
    if (confirmed) fail(confirmed + " confirmed/static_verified findings on the clean fixture (false positive)")
    if (actionable) fail(actionable + " non-informational findings on the clean fixture (false positive)")
    console.log([s.runId, journal, total, findings.length].join(" "))
  ' "$SMOKE_OUT" 2>&1)"; then
    scan_reason="$(grep -m1 '^FAIL' <<<"$scan_check" || tail -n 1 <<<"$scan_check")"
    fail "0-LLM scan verification failed: $(sanitize_stream <<<"$scan_reason" | sed 's/^  | //')"
  fi
  read -r SCAN_RUN_ID scan_journal scan_assignments scan_findings <<<"$(tail -n 1 <<<"$scan_check")"
  [[ "$SCAN_RUN_ID" =~ ^[0-9a-f-]{36}$ ]] || fail "could not read the scan runId."
  say "0-LLM kovo scan OK in $(( $(date +%s) - scan_started ))s (run complete, ${scan_assignments} assignments complete, 0 confirmed, ${scan_findings} informational-only findings, sqlite ${scan_journal})"

  # --- 9. kovo's own LinuxWorkerBackend spawns a real sibling worker session ----------------
  ASSIGNMENT_ID="$(cat /proc/sys/kernel/random/uuid)"
  [[ "$ASSIGNMENT_ID" =~ ^[0-9a-f-]{36}$ ]] || fail "could not mint an assignment id."
  say "opening a real kovo worker session via LinuxWorkerBackend inside the production container..."
  if ! session_out="$(timeout 120 docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e '
    const [assignmentId, expectedImage, scratchVolume] = process.argv.slice(1)
    process.env.KOVO_WARM_WORKERS = "0"
    const { execFileSync } = await import("node:child_process")
    const { LinuxWorkerBackend } = await import("/app/src/server/runtime/sandbox/worker-backend.ts")
    const docker = args => execFileSync("docker", args, { encoding: "utf8" })
    const byLabel = flag => docker(["ps", flag, "--no-trunc", "--filter", `label=dev.kovo.assignment=${assignmentId}`]).split("\n").filter(Boolean)
    const fail = msg => { throw new Error(msg) }
    const backend = new LinuxWorkerBackend({ workspace: { id: "kovo-prod-smoke", directory: process.env.KOVO_DATA_DIR || "/data" } })
    const session = await backend.openSession(assignmentId, AbortSignal.timeout(60_000))
    const canary = "kovo-prod-smoke-canary"
    let execOut = ""
    try {
      const staged = await session.stage("smoke.txt", canary, AbortSignal.timeout(30_000))
      const ids = byLabel("-q")
      if (ids.length !== 1) fail(`expected exactly 1 running worker container, found ${ids.length}`)
      const [c] = JSON.parse(docker(["inspect", ids[0]]))
      if (c.Config.Image !== expectedImage) fail(`worker image ${c.Config.Image}`)
      if (c.Config.User !== "10001:10001") fail(`worker user ${c.Config.User}`)
      if (c.HostConfig.NetworkMode !== "none") fail(`worker network ${c.HostConfig.NetworkMode}`)
      if (c.HostConfig.ReadonlyRootfs !== true) fail("worker rootfs is writable")
      if (c.HostConfig.Privileged) fail("worker is privileged")
      if (!(c.HostConfig.CapDrop || []).includes("ALL")) fail("worker does not drop ALL capabilities")
      if (!(c.HostConfig.SecurityOpt || []).some(o => o.startsWith("no-new-privileges"))) fail("worker lacks no-new-privileges")
      if (c.Mounts.some(m => m.Destination === "/var/run/docker.sock" || m.Source === "/var/run/docker.sock")) fail("worker can see docker.sock")
      if (!c.Mounts.some(m => m.Type === "volume" && m.Name === scratchVolume)) fail("worker does not mount the KOVO_WORKER_SCRATCH_VOLUME subpath")
      const res = await session.exec(`wc -c < ${staged} > /work/out.txt`, ["out.txt"], AbortSignal.timeout(30_000))
      execOut = String(res.outputs["out.txt"] ?? "").trim()
      if (res.exitCode !== 0 || execOut !== String(canary.length)) fail(`worker exec exit=${res.exitCode}`)
    } finally {
      await session.close()
    }
    const left = byLabel("-aq")
    if (left.length) fail(`${left.length} worker container(s) left after session.close()`)
    console.log("KOVO_WORKER_SESSION_OK image=" + expectedImage + " uid=10001 network=none scratch=volume")
  ' "$ASSIGNMENT_ID" "$WORKER_IMAGE" "$SCRATCH_VOLUME" 2>&1)"; then
    printf '%s\n' "$session_out" | grep -E 'Error|fail' | head -n 5 | sanitize_stream >&2
    fail_with_logs "kovo LinuxWorkerBackend could not run a real sibling worker session."
  fi
  grep -q '^KOVO_WORKER_SESSION_OK ' <<<"$session_out" || fail "worker session probe did not report success."
  say "kovo LinuxWorkerBackend spawned a real $WORKER_IMAGE session (UID 10001, --network none, read-only, scratch volume) and removed it"

  # --- 10. browser-sandbox-e2e: real "Sign in with browser" with chromiumSandbox: true -------
  # Hermetic login fixture (same hardened kovo-image pattern as the scan fixture) on the ephemeral
  # bridge: GET /login renders a form at fixed coordinates, POST /login sets an HttpOnly session cookie
  # and 303s to /dashboard, and /dashboard is served only to that cookie. The credential is a per-run
  # throwaway that is never printed.
  LOGIN_PASS="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [[ "$LOGIN_PASS" =~ ^[0-9a-f]{32}$ ]] || fail "could not mint a throwaway fixture credential."
  say "browser-sandbox-e2e: starting login fixture $LOGIN_ALIAS:$LOGIN_PORT on $NETWORK..."
  docker run -d --name "$LOGIN_FIXTURE" --label "$LABEL" --restart no \
    --network "$NETWORK" --network-alias "$LOGIN_ALIAS" \
    --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint node "$KOVO_IMAGE" -e '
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
    return send(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kovo Smoke Dashboard</title></head><body><h1 id="whoami">Signed in as ${user}</h1></body></html>`)
  }
  send(res, 404, "not found", { "content-type": "text/plain" })
}).listen(Number(port), "0.0.0.0")
' "$LOGIN_PORT" "$LOGIN_USER" "$LOGIN_PASS" >/dev/null || fail "could not start the login fixture container."

  login_ready=0
  for _ in $(seq 1 40); do
    if docker exec "$CONTAINER" node -e '
      fetch(process.argv[1], { signal: AbortSignal.timeout(2000) })
        .then(r => process.exit(r.status === 200 ? 0 : 1), () => process.exit(1))
    ' "http://${LOGIN_ALIAS}:${LOGIN_PORT}/health" >/dev/null 2>&1; then
      login_ready=1
      break
    fi
    sleep 0.25
  done
  [[ "$login_ready" -eq 1 ]] || fail "kovo container cannot reach the login fixture at ${LOGIN_ALIAS}:${LOGIN_PORT} on $NETWORK."

  # Drive the exact capture path behind "Sign in with browser" (startInteractiveLoginCapture ->
  # launchPlaywrightChromium, no injected launcher) with KOVO_INSECURE_NO_SANDBOX explicitly unset.
  # The kernel is the witness: Chromium processes must carry no --no-sandbox and at least one must run
  # in a nested PID namespace (the zygote/renderer namespace sandbox).
  say "browser-sandbox-e2e: Sign in with browser (startInteractiveLoginCapture, chromiumSandbox: true) inside the hardened production container..."
  if ! browser_out="$(timeout 150 docker exec -u 10001:10001 -w /app "$CONTAINER" \
    env -u KOVO_INSECURE_NO_SANDBOX \
    node "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e '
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
      session = await auth.startInteractiveLoginCapture({ projectId: "kovo-prod-smoke", targetOrigin: origin, allowLocalLab: true, ttlMs: 120_000 })
      if (session.lastError()) fail("initial navigation error: " + session.lastError())
      if (path(session.currentUrl()) !== "/login") fail("expected the fixture to land on /login, got " + path(session.currentUrl()))
      const chromium = procs().filter(isChromium)
      if (chromium.length < 2) fail(`expected a multi-process Chromium, found ${chromium.length} process(es)`)
      if (chromium.some(p => p.argv.some(a => a === "--no-sandbox" || a.startsWith("--no-sandbox=")))) fail("a Chromium process runs with --no-sandbox")
      const sandboxed = chromium.filter(p => nspidDepth(p) >= 2).length
      if (sandboxed < 1) fail("no Chromium process runs in a nested PID namespace (namespace sandbox inactive)")
      for (let i = 0; i < 100 && !session.latestFrame(); i++) await sleep(100)
      if (!session.latestFrame()?.data) fail("no screencast frame was rendered")
      // Forwarded operator input, exactly as the UI relays it over the capture channel.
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
      if (path(session.currentUrl()) !== "/dashboard") fail("sign-in did not reach /dashboard (at " + path(session.currentUrl()) + ")")
      const reload = await session.navigate(origin + "/dashboard")
      if (path(reload.url) !== "/dashboard" || session.lastError()) fail("authenticated /dashboard reload bounced to " + path(reload.url))
      const bundle = await session.completeCapture()
      const cookies = bundle.storageState?.cookies ?? []
      const cookie = cookies.find(c => c.name === "kovo_smoke_session")
      if (!cookie) fail(`session cookie was not captured (${cookies.length} cookies)`)
      if (cookie.value !== "sess-" + createHash("sha256").update(pass).digest("hex")) fail("captured session cookie value mismatch")
      if (cookie.httpOnly !== true) fail("captured session cookie lost HttpOnly")
      const state = await (await fetch(origin + "/__smoke/state", { signal: AbortSignal.timeout(5000) })).json()
      if (state.logins !== 1 || state.authedDashboard < 2) fail(`fixture saw logins=${state.logins} authedDashboard=${state.authedDashboard}`)
      summary = `chromium=${chromium.length} nestedPidNs=${sandboxed} logins=${state.logins} authedDashboard=${state.authedDashboard} cookies=${cookies.length}`
    } finally {
      await session?.dispose().catch(() => undefined)
    }
    for (let i = 0; i < 100 && procs().some(isChromium); i++) await sleep(100)
    const left = procs().filter(isChromium).length
    if (left) fail(`${left} Chromium process(es) still alive after the capture closed`)
    console.log("KOVO_BROWSER_SANDBOX_OK chromiumSandbox=true " + summary)
  ' "http://${LOGIN_ALIAS}:${LOGIN_PORT}" "$LOGIN_USER" "$LOGIN_PASS" 2>&1)"; then
    printf '%s\n' "$browser_out" | grep -E 'FAIL|Error|sandbox' | head -n 5 | sanitize_stream >&2
    fail_with_logs "browser-sandbox-e2e: Sign in with browser failed inside the hardened container (chromiumSandbox: true)."
  fi
  grep -q '^KOVO_BROWSER_SANDBOX_OK chromiumSandbox=true ' <<<"$browser_out" \
    || fail "browser-sandbox-e2e: capture probe did not report success."
  if grep -qiE 'No usable sandbox|--no-sandbox' <<<"$browser_out"; then
    fail "browser-sandbox-e2e: Chromium reported a sandbox failure or --no-sandbox fallback."
  fi
  unset LOGIN_PASS

  # Container-wide: no Chromium survived and nothing became a zombie under the server's PID 1.
  if ! procs_check="$(docker exec "$CONTAINER" node -e '
    const fs = require("node:fs")
    const procs = fs.readdirSync("/proc").filter(d => /^[0-9]+$/.test(d)).flatMap(pid => {
      try { return [{ status: fs.readFileSync(`/proc/${pid}/status`, "utf8"), exe: fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0")[0] }] } catch { return [] }
    })
    const field = (p, k) => (new RegExp("^" + k + ":\\s*(\\S+)", "m").exec(p.status) || [])[1]
    const chromium = procs.filter(p => /ms-playwright|headless_shell|chrom/i.test(p.exe)).length
    const zombies = procs.filter(p => field(p, "State") === "Z").map(p => field(p, "Name") + "(ppid " + field(p, "PPid") + ")")
    if (chromium || zombies.length) { console.log(`FAIL chromium=${chromium} zombies=${zombies.length} ${zombies.slice(0, 5).join(" ")}`); process.exit(1) }
    console.log("ok")
  ' 2>&1)"; then
    fail_with_logs "browser-sandbox-e2e: leftover browser processes after close ($(grep -m1 '^FAIL' <<<"$procs_check" || tail -n 1 <<<"$procs_check"))."
  fi
  say "browser-sandbox-e2e OK: ${browser_out#KOVO_BROWSER_SANDBOX_OK } (0 Chromium / 0 zombie processes left)"

  # Negative control: the SAME hardening minus docker/chromium-seccomp.json (Docker's default seccomp
  # profile) must fail closed with Chromium's "No usable sandbox!" and Kovo's no-fallback error, proving
  # the profile is what makes the sandbox work (and that Kovo never silently drops to --no-sandbox).
  say "browser-sandbox-e2e negative control: same launch under Docker's DEFAULT seccomp profile must fail closed..."
  set +e
  nosandbox_out="$(timeout 90 docker run --rm --name "$NO_SANDBOX_PROBE" --label "$LABEL" \
    --network none --user 10001:10001 \
    --security-opt no-new-privileges:true --security-opt apparmor=unconfined --cap-drop=ALL --shm-size=512m \
    -w /app --entrypoint node "$KOVO_IMAGE" "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e '
    const { launchPlaywrightChromium, buildPlaywrightChromiumLaunchOptions } = await import("/app/src/server/boundary/browser/launch.ts")
    const opts = buildPlaywrightChromiumLaunchOptions({ env: {} })
    try {
      const browser = await launchPlaywrightChromium(opts)
      await browser.close()
      console.log("NEGATIVE_CONTROL_LAUNCHED chromiumSandbox=" + opts.chromiumSandbox)
      process.exit(3)
    } catch (err) {
      const msg = String(err?.message ?? err)
      const ok = opts.chromiumSandbox === true && /No usable sandbox/.test(msg) && /refusing to fall back to --no-sandbox/.test(msg)
      console.log(ok ? "NEGATIVE_CONTROL_FAILED_CLOSED" : "NEGATIVE_CONTROL_UNEXPECTED " + msg.split("\n")[0].slice(0, 160))
      process.exit(ok ? 0 : 4)
    }
  ' 2>&1)"
  nosandbox_rc=$?
  set -e
  if [[ "$nosandbox_rc" -ne 0 ]] || ! grep -q '^NEGATIVE_CONTROL_FAILED_CLOSED$' <<<"$nosandbox_out"; then
    printf '%s\n' "$nosandbox_out" | grep -E '^NEGATIVE_CONTROL' | head -n 2 | sanitize_stream >&2
    fail "browser-sandbox-e2e negative control: Chromium under Docker's default seccomp did not fail closed with 'No usable sandbox!' (rc=$nosandbox_rc)."
  fi
  say "browser-sandbox-e2e negative control OK (default seccomp -> 'No usable sandbox!', no --no-sandbox fallback)"

  # --- 11. CLI-written SQLite store is served by the production SSR UI ----------------------
  # The CLI keeps its own store under --output-dir and every store is single-process, so a read-only
  # viewer server (no docker.sock) takes it over only after the CLI exited.
  say "booting read-only viewer server on $SMOKE_OUT/data..."
  docker run -d --name "$VIEWER" --label "$LABEL" --restart no \
    "${KOVO_HARDENING[@]}" \
    -p "127.0.0.1::${CONTAINER_PORT}" \
    -v "$DATA_VOLUME:/data" \
    -e KOVO_DATA_DIR="$SMOKE_OUT/data" \
    -e KOVO_WORKER_IMAGE="$WORKER_IMAGE" \
    -e KOVO_WORKER_AUTO_PULL=0 \
    "$KOVO_IMAGE" >/dev/null || fail "docker run failed for the viewer server."
  VIEWER_PORT="$(resolve_host_port "$VIEWER")" || fail "could not resolve the viewer's published loopback port."
  wait_healthy "$VIEWER" "$VIEWER_PORT" "viewer"
  VIEWER_JAR="$WORKDIR/viewer-cookies.txt"
  bootstrap_login "$VIEWER" "$SMOKE_OUT/data/bootstrap" "$VIEWER_PORT" "$VIEWER_JAR" \
    || { sanitized_logs "$VIEWER" >&2; fail "viewer bootstrap handshake failed."; }
  RUN_HTML="$WORKDIR/run.html"
  run_code="$(curl -sS --max-time 20 --connect-to "127.0.0.1:${CONTAINER_PORT}:127.0.0.1:${VIEWER_PORT}" \
    -b "$VIEWER_JAR" -o "$RUN_HTML" -w '%{http_code}' "${BASE_URL}/runs/${SCAN_RUN_ID}" 2>/dev/null || true)"
  if [[ "$run_code" != "200" ]]; then
    sanitized_logs "$VIEWER" >&2
    fail "viewer GET /runs/<runId> returned HTTP ${run_code:-none} (expected 200)."
  fi
  grep -qi '<html' "$RUN_HTML" || fail "viewer GET /runs/<runId> did not return HTML."
  grep -qF -- "$SCAN_RUN_ID" "$RUN_HTML" || fail "viewer GET /runs/<runId> HTML does not name the scanned run."
  say "SSR UI GET /runs/<runId> -> 200 on the CLI-written store ($(wc -c <"$RUN_HTML" | tr -d ' ') bytes)"
  docker rm -f "$VIEWER" >/dev/null 2>&1 || true
else
  say "--quick: skipping E2E legs (0-LLM scan, real worker session, browser-sandbox-e2e, SSR run viewer)"
fi

# --- 12. Server stayed healthy -------------------------------------------------------------
state="$(container_state)"
restarts="$(docker inspect -f '{{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo '?')"
[[ "$state" == "running" && "$restarts" == "0" ]] \
  || fail_with_logs "server container ended in state '$state' with $restarts restarts."
final_health="$("${CURL[@]}" -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null || true)"
[[ "$final_health" == "200" ]] || fail_with_logs "GET /health returned ${final_health:-none} after the E2E legs."

say "PASS ($KOVO_IMAGE + $WORKER_IMAGE, $(( $(date +%s) - START_TS ))s)"
