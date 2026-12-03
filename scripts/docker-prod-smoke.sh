#!/usr/bin/env bash
# Hermetic, zero-LLM full-stack E2E smoke for the PRODUCTION `kovo` server image (~30–45s once images
# exist). Shared by `.github/workflows/verify.yml` (docker-and-boundaries) and the pre-tag
# `candidate-smoke` job in `.github/workflows/release.yml`, so a broken container fails before any tag
# or :latest move.
#
# Proves, against locally built images (nothing is pushed; only the pinned docker-socket-proxy sidecar
# image is pulled when it is not already present):
#   1. the image is the hardened runtime: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, --omit=dev deps;
#   2. the server boots in the EXACT docker-compose.yml topology: a real `tecnativa/docker-socket-proxy:0.3`
#      sidecar (`docker-proxy`, same env as compose incl. EXEC=0 / VOLUMES=0 / NETWORKS=0 / SYSTEM=0,
#      /var/run/docker.sock mounted :ro) on an `internal: true` bridge, and `kovo` reaching Docker ONLY via
#      DOCKER_HOST=tcp://docker-proxy:2375 (no docker.sock inside kovo), with named /data + /scratch
#      volumes, KOVO_WORKER_SCRATCH_VOLUME, PORT=8000, KOVO_LISTEN_HOST=0.0.0.0, and the compose hardening
#      no-new-privileges:true + seccomp=docker/chromium-seccomp.json + apparmor=unconfined +
#      --cap-drop=ALL + --shm-size=512m + init, plus KOVO_WORKER_IMAGE=<worker-image>; `GET /health` == 200;
#   3. the owner bootstrap handshake works, the SSR homepage `GET /` returns 200 HTML, and EVERY
#      `/assets/*.js` + `/assets/*.css` it references returns 200 with a non-empty body (catches broken
#      Vite client builds);
#   4. Web-UI production contract: `GET /settings` + every asset it references + the whole built client
#      bundle carry ZERO internal benchmark provider strings, and the real `createRun` server function
#      (POST /_serverFn/<id>, session cookie, same-origin) fails closed with MODEL_REQUIRED on a store with
#      0 model profiles (non-LLM scans are unreachable from the web UI) and persists no run;
#   5. the CLI (`scripts/cli.ts --help`) loads its full static import graph under the Node hardening flags;
#   6. least privilege through the proxy: `docker version` / `docker image inspect <worker-image>` and a
#      `--rm` hardened sibling worker (UID 10001, --read-only, --network none, --cap-drop ALL,
#      no-new-privileges) succeed, while `docker -H tcp://docker-proxy:2375 exec` (EXEC=0), volume
#      (VOLUMES=0) and network (NETWORKS=0) API calls are rejected with HTTP 403;
#   7. (E2E, skipped by --quick) a real 0-LLM `kovo scan --no-llm` inside the production container against a
#      hermetic clean HTTP fixture on a dedicated ephemeral Docker bridge network (negative control first:
#      the same scan WITHOUT --no-llm on 0 model profiles fails fast with V9_MODEL_REQUIRED, exit 1): exit 0,
#      /data/smoke-out/summary.json `status == "complete"`, report + SARIF written, the CLI SQLite store
#      on /data recorded the run complete with zero failed assignments / failure events, and 0 confirmed
#      or non-informational findings on the clean fixture (informational header baselines such as HSTS
#      stay inconclusive over plain HTTP);
#   8. (E2E) kovo's own LinuxWorkerBackend, running inside the production container, spawns a REAL
#      sibling kovo-worker session THROUGH the EXEC=0 proxy (UID 10001, --network none, read-only,
#      cap-drop ALL, scratch volume subpath, /kovo-ipc mount, no docker.sock), stages + execs inside it,
#      returns a 72 KiB (> IPC_SPILL_THRESHOLD) payload via the /kovo-ipc spill with SHA-256 parity, issues
#      0 `docker exec` calls / 0 HTTP 403s, and leaves 0 containers and 0 /dev/shm or /scratch dirs. A
#      0-LLM scan never opens worker sessions (the source audit + agentic lanes require a model profile),
#      so this drives the exact production spawn primitive directly;
#   9. (E2E) a real `kovo_verify` warm verify session through the EXEC=0 proxy: a VerifyRpcServer (Unix
#      socket on the scratch volume) + the per-run RunContainerPool attached `bridge.ts --session`
#      container run an oracle-verified benign canary against the fixture, a > 64 KiB spilled verify
#      result, and a second attempt that REUSES the same verify container; 0 `docker exec` calls, 0 HTTP
#      403s, 0 leaked containers or /dev/shm / /scratch dirs after eviction;
#  10. (E2E, browser-sandbox-e2e) the real "Sign in with browser" capture path
#      (`startInteractiveLoginCapture` -> `launchPlaywrightChromium`) runs inside the hardened production
#      container with KOVO_INSECURE_NO_SANDBOX unset: Chromium launches with `chromiumSandbox: true` (no
#      `--no-sandbox`, renderers in nested PID namespaces), signs in to a hermetic loopback-bridge login
#      fixture via forwarded mouse/keyboard input, captures the session cookie, and exits with zero
#      leftover Chromium or zombie processes. A negative control proves the profile is load-bearing:
#      the same launch under Docker's DEFAULT seccomp profile must fail closed with "No usable sandbox!";
#  11. (E2E) the CLI-written SQLite store on the shared /data volume is served by the production SSR UI:
#      a read-only viewer server (no Docker access) boots on it and the authenticated `GET /runs/<runId>`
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
SMOKE_OUT_MODEL_REQUIRED="/data/smoke-out-model-required"
# docker-compose.yml services.docker-proxy, applied verbatim (checked against the compose file below).
PROXY_IMAGE="tecnativa/docker-socket-proxy:0.3"
PROXY_ALIAS="docker-proxy"
PROXY_PORT=2375
DOCKER_PROXY_HOST="tcp://${PROXY_ALIAS}:${PROXY_PORT}"
PROXY_ENV=(
  LOG_LEVEL=warning
  CONTAINERS=1
  IMAGES=1
  POST=1
  INFO=1
  PING=1
  AUTH=0
  BUILD=0
  COMMIT=0
  CONFIGS=0
  DISTRIBUTION=0
  EVENTS=0
  EXEC=0
  GRPC=0
  NETWORKS=0
  NODES=0
  PLUGINS=0
  SECRETS=0
  SERVICES=0
  SESSION=0
  SWARM=0
  SYSTEM=0
  TASKS=0
  VOLUMES=0
)
# Internal benchmark provider strings that must never ship in the web UI (zero-allowlist).
INTERNAL_PROVIDER_STRINGS=(
  'Morph Ultra'
  'OpenCode Go'
  'morph-dsv41flash'
  'api.morphllm.com'
  'opencode.ai/inference'
  'OpenScale'
)
# Worker bridge spills any response line above IPC_SPILL_THRESHOLD (48 KiB, worker/bridge.ts) to /kovo-ipc.
SPILL_BYTES=73728

usage() {
  cat <<'EOF'
Usage: bash scripts/docker-prod-smoke.sh [options]

Hermetic, zero-LLM full-stack E2E smoke for the production kovo server image.

Options:
  --kovo-image <image>     Production kovo server image to boot (default: kovo-ci-smoke:local)
  --worker-image <image>   kovo-worker image for KOVO_WORKER_IMAGE + sibling spawn (default: kovo-worker:local)
  --boot-timeout <sec>     Max seconds to wait for GET /health == 200 (default: 45)
  --scan-timeout <sec>     `kovo scan --timeout-sec` for the 0-LLM E2E scan (default: 90)
  --quick                  Skip the E2E legs (fixture scan, real worker session + /kovo-ipc spill,
                           kovo_verify warm verify session, browser-sandbox-e2e, SSR run viewer)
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
PROXY="${RUN_ID}-docker-proxy"
PROXY_NETWORK="${RUN_ID}-docker-socket-net"
VERIFY_RUN_ID="${RUN_ID}-verify"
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
  network:        $NETWORK (ephemeral bridge) + $PROXY_NETWORK (internal docker_socket_net)
  docker-proxy:   $PROXY ($PROXY_IMAGE, alias $PROXY_ALIAS:$PROXY_PORT)
  volumes:        $DATA_VOLUME -> /data, $SCRATCH_VOLUME -> /scratch
  boot timeout:   ${BOOT_TIMEOUT_SEC}s
  scan timeout:   ${SCAN_TIMEOUT_SEC}s
  e2e legs:       $e2e_mode
  1. Assert image config: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, no dev deps (--omit=dev).
  2. docker network create --internal $PROXY_NETWORK; docker run -d $PROXY_IMAGE --network-alias $PROXY_ALIAS
       -v /var/run/docker.sock:/var/run/docker.sock:ro -e ${PROXY_ENV[*]}
     docker create --network $NETWORK -v $DATA_VOLUME:/data -v $SCRATCH_VOLUME:/scratch
       -e DOCKER_HOST=$DOCKER_PROXY_HOST (NO docker.sock mount)
       ${KOVO_HARDENING[*]}
       -e KOVO_WORKER_IMAGE=$WORKER_IMAGE -e KOVO_WORKER_SCRATCH_VOLUME=$SCRATCH_VOLUME
       -e PORT=$CONTAINER_PORT -e KOVO_LISTEN_HOST=0.0.0.0 -p 127.0.0.1::$CONTAINER_PORT $KOVO_IMAGE;
     docker network connect $PROXY_NETWORK; docker start.
  3. docker-compose.yml topology parity: docker-proxy image + env (EXEC=0) + docker.sock:ro + internal
       docker_socket_net; kovo DOCKER_HOST=$DOCKER_PROXY_HOST with no docker.sock; /data, /scratch,
       KOVO_WORKER_SCRATCH_VOLUME, PORT=8000, KOVO_LISTEN_HOST=0.0.0.0, USER 10001, security_opt
       (no-new-privileges, seccomp profile content, apparmor=unconfined), cap_drop ALL, shm_size 512m;
       PID 1 runs seccomp-filtered with NoNewPrivs=1 and an empty capability bounding set; init: true.
  4. Poll GET /health until 200 (fail fast with sanitized last 25 log lines).
  5. Bootstrap handshake (secret read via docker exec, never printed), GET / == 200 HTML, and every
       referenced /assets/*.js + /assets/*.css == 200 non-empty.
  6. Web-UI production contract: GET /settings + its assets + build/client contain 0 internal provider
       strings (${INTERNAL_PROVIDER_STRINGS[*]}); POST /_serverFn/<createRun id> with 0 model profiles
       fails closed with MODEL_REQUIRED and persists no run.
  7. docker exec: node ${NODE_HARDENING_FLAGS[*]} scripts/cli.ts --help
  8. Through $DOCKER_PROXY_HOST: docker version + image inspect $WORKER_IMAGE + --rm hardened sibling worker;
       EXEC=0 negative control: docker -H $DOCKER_PROXY_HOST exec (and volume ls / network ls) => HTTP 403.
  9. [e2e] Clean HTTP fixture $FIXTURE (alias $FIXTURE_ALIAS:$FIXTURE_PORT on $NETWORK), then
       negative control: scripts/cli.ts scan --local-lab (NO --no-llm, 0 model profiles)
       --output-dir $SMOKE_OUT_MODEL_REQUIRED => exit 1, run failed, V9_MODEL_REQUIRED event; then
       docker exec: node ${NODE_HARDENING_FLAGS[*]} scripts/cli.ts scan --local-lab --no-llm
       --origin http://$FIXTURE_ALIAS:$FIXTURE_PORT --timeout-sec $SCAN_TIMEOUT_SEC --output-dir $SMOKE_OUT
       => exit 0, summary.json complete, SQLite run complete, 0 confirmed findings.
 10. [e2e] kovo LinuxWorkerBackend.openSession inside the container spawns a real $WORKER_IMAGE
       sibling through the EXEC=0 proxy (UID 10001, --network none, read-only, scratch volume, /kovo-ipc),
       stage + exec + ${SPILL_BYTES}-byte /kovo-ipc spill with SHA-256 parity, close; 0 docker exec, 0 HTTP 403,
       0 leaked containers or /dev/shm / /scratch dirs.
 11. [e2e] kovo_verify warm verify session through the EXEC=0 proxy (VerifyRpcServer + RunContainerPool):
       oracle-verified benign canary, > 64 KiB spilled verify output, container reuse on a second attempt;
       0 docker exec, 0 HTTP 403, 0 leaked containers or /dev/shm / /scratch dirs after eviction.
 12. [e2e] browser-sandbox-e2e: login fixture $LOGIN_FIXTURE ($LOGIN_ALIAS:$LOGIN_PORT on $NETWORK), then
       docker exec (KOVO_INSECURE_NO_SANDBOX unset): startInteractiveLoginCapture launches Chromium with
       chromiumSandbox: true (no --no-sandbox, renderers in nested PID namespaces), signs in via forwarded
       mouse/keyboard input, captures the session cookie, closes with zero Chromium/zombie processes left.
       Negative control: the same launch under Docker's default seccomp fails with "No usable sandbox!".
 13. [e2e] Read-only viewer server on $SMOKE_OUT/data: authenticated GET /runs/<runId> == 200.
 14. Assert server + docker-proxy still running with zero restarts; trap removes containers, the proxy,
       kovo-spawned workers, both networks, volumes, and temp dir.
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
  # The docker-proxy sidecar goes after the server (the server's exit hooks may still use it).
  docker rm -f "$PROXY" >/dev/null 2>&1 || true
  local leftovers
  leftovers="$( {
    docker ps -aq --filter "label=${LABEL}"
    [[ -n "$ASSIGNMENT_ID" ]] && docker ps -aq --filter "label=dev.kovo.assignment=${ASSIGNMENT_ID}"
    docker ps -aq --filter "label=dev.kovo.run=${VERIFY_RUN_ID}"
    docker ps -aq --filter "volume=${SCRATCH_VOLUME}"
    docker ps -aq --filter "volume=${DATA_VOLUME}"
    docker ps -aq --filter "network=${NETWORK}"
    docker ps -aq --filter "network=${PROXY_NETWORK}"
  } 2>/dev/null | sort -u || true)"
  if [[ -n "$leftovers" ]]; then
    # shellcheck disable=SC2086
    docker rm -f $leftovers >/dev/null 2>&1 || true
  fi
  docker network rm "$NETWORK" "$PROXY_NETWORK" >/dev/null 2>&1 || true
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
# The pinned docker-socket-proxy sidecar is the only image this smoke may pull (compose pulls it too).
if ! docker image inspect "$PROXY_IMAGE" >/dev/null 2>&1; then
  say "pulling docker-proxy sidecar image $PROXY_IMAGE..."
  docker pull -q "$PROXY_IMAGE" >/dev/null || fail "could not pull docker-proxy sidecar image '$PROXY_IMAGE'."
fi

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

# --- 2. Boot the EXACT docker-compose.yml topology: docker-proxy sidecar + kovo --------------
# Named /data + /scratch volumes, KOVO_WORKER_SCRATCH_VOLUME, and the security_opt/cap_drop/shm_size
# hardening (KOVO_HARDENING) mirror docker-compose.yml's default mode, and kovo reaches Docker ONLY through
# the real tecnativa/docker-socket-proxy sidecar (PROXY_ENV, EXEC=0) on an internal bridge, exactly like
# compose's `docker_socket_net`. The one intentional divergence (hermetic smoke): KOVO_WORKER_AUTO_PULL=0
# so the worker image is never pulled.
docker network create --driver bridge --label "$LABEL" "$NETWORK" >/dev/null \
  || fail "could not create ephemeral bridge network '$NETWORK'."
docker network create --driver bridge --internal --label "$LABEL" "$PROXY_NETWORK" >/dev/null \
  || fail "could not create internal docker_socket_net bridge '$PROXY_NETWORK'."
docker volume create --label "$LABEL" "$DATA_VOLUME" >/dev/null \
  && docker volume create --label "$LABEL" "$SCRATCH_VOLUME" >/dev/null \
  || fail "could not create ephemeral /data + /scratch volumes."

PROXY_ENV_ARGS=()
for kv in "${PROXY_ENV[@]}"; do PROXY_ENV_ARGS+=(-e "$kv"); done
say "booting docker-proxy sidecar $PROXY_IMAGE (EXEC=0, docker.sock:ro) on internal $PROXY_NETWORK..."
docker run -d --name "$PROXY" --label "$LABEL" --restart no \
  --network "$PROXY_NETWORK" --network-alias "$PROXY_ALIAS" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "${PROXY_ENV_ARGS[@]}" \
  "$PROXY_IMAGE" >/dev/null \
  || fail "docker run failed for the docker-proxy sidecar '$PROXY_IMAGE'."

# create + network connect + start: kovo joins both bridges (like compose's default + docker_socket_net)
# before its first Docker API call, without relying on multi --network `docker run` support.
say "booting $KOVO_IMAGE (DOCKER_HOST=$DOCKER_PROXY_HOST, no docker.sock, KOVO_WORKER_IMAGE=$WORKER_IMAGE, compose hardening + chromium-seccomp.json)..."
docker create --name "$CONTAINER" --label "$LABEL" --restart no \
  --network "$NETWORK" \
  "${KOVO_HARDENING[@]}" \
  -p "127.0.0.1::${CONTAINER_PORT}" \
  -v "$DATA_VOLUME:/data" -v "$SCRATCH_VOLUME:/scratch" \
  -e DOCKER_HOST="$DOCKER_PROXY_HOST" \
  -e PORT="$CONTAINER_PORT" \
  -e KOVO_LISTEN_HOST=0.0.0.0 \
  -e KOVO_DATA_DIR=/data \
  -e KOVO_CONTAINER_SCRATCH_DIR=/scratch \
  -e KOVO_WORKER_SCRATCH_VOLUME="$SCRATCH_VOLUME" \
  -e KOVO_WORKER_IMAGE="$WORKER_IMAGE" \
  -e KOVO_WORKER_AUTO_PULL=0 \
  "$KOVO_IMAGE" >/dev/null \
  || fail "docker create failed for '$KOVO_IMAGE'."
docker network connect "$PROXY_NETWORK" "$CONTAINER" \
  || fail "could not attach the server container to the internal docker_socket_net '$PROXY_NETWORK'."
docker start "$CONTAINER" >/dev/null || fail "docker start failed for '$KOVO_IMAGE'."

# --- 3. docker-compose.yml topology + runtime parity ----------------------------------------
# Extract a service block (dependency-free: no yq/PyYAML) and require every runtime knob this smoke
# relies on to still be declared there, then prove the booted containers match it.
compose_service() {
  awk -v want="  $1:" '
    /^services:/ { in_services = 1; next }
    in_services && /^[^[:space:]#]/ { in_services = 0 }
    in_services && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { in_svc = ($0 ~ "^" want "[[:space:]]*$"); next }
    in_svc { print }
  ' "$COMPOSE_FILE"
}
compose_kovo="$(compose_service kovo)"
[[ -n "$compose_kovo" ]] || fail "docker-compose.yml has no services.kovo block."
for needle in \
  'PORT: "8000"' \
  'KOVO_LISTEN_HOST: "0.0.0.0"' \
  'KOVO_DATA_DIR: /data' \
  'KOVO_CONTAINER_SCRATCH_DIR: /scratch' \
  'KOVO_WORKER_SCRATCH_VOLUME: ' \
  '- kovo_data:/data' \
  '- kovo_scratch:/scratch' \
  'DOCKER_HOST: tcp://docker-proxy:2375' \
  '- docker_socket_net' \
  ':8000"'; do
  grep -qF -- "$needle" <<<"$compose_kovo" \
    || fail "docker-compose.yml services.kovo drifted: missing '$needle' (update this smoke in lockstep)."
done
[[ "$DOCKER_PROXY_HOST" == "tcp://docker-proxy:2375" ]] || fail "DOCKER_PROXY_HOST must equal compose's DOCKER_HOST."
grep -v '^[[:space:]]*#' <<<"$compose_kovo" | grep -qF 'docker.sock' \
  && fail "docker-compose.yml services.kovo must not mount docker.sock (only docker-proxy may)."
# services.docker-proxy: pinned image, read-only socket, and EXACTLY the PROXY_ENV environment.
compose_proxy="$(grep -v '^[[:space:]]*#' <<<"$(compose_service docker-proxy)")"
[[ -n "$compose_proxy" ]] || fail "docker-compose.yml has no services.docker-proxy block."
for needle in \
  "image: ${PROXY_IMAGE}" \
  '- /var/run/docker.sock:/var/run/docker.sock:ro' \
  '- docker_socket_net'; do
  grep -qF -- "$needle" <<<"$compose_proxy" \
    || fail "docker-compose.yml services.docker-proxy drifted: missing '$needle' (update this smoke in lockstep)."
done
compose_proxy_env="$(awk '
  /^    environment:[[:space:]]*$/ { in_env = 1; next }
  in_env && /^    [^[:space:]]/ { in_env = 0 }
  in_env && /^      [A-Z_]+:/ { k = $1; sub(/:$/, "", k); v = $2; gsub(/"/, "", v); print k "=" v }
' <<<"$compose_proxy" | sort)"
smoke_proxy_env="$(printf '%s\n' "${PROXY_ENV[@]}" | sort)"
[[ "$compose_proxy_env" == "$smoke_proxy_env" ]] \
  || fail "docker-compose.yml services.docker-proxy environment drifted from PROXY_ENV (update this smoke in lockstep): $(diff <(echo "$compose_proxy_env") <(echo "$smoke_proxy_env") | grep -E '^[<>]' | tr '\n' ' ')"
grep -qxF 'EXEC=0' <<<"$compose_proxy_env" || fail "docker-compose.yml docker-proxy must keep EXEC: \"0\"."
# networks.docker_socket_net must stay an internal-only bridge.
awk '/^networks:/ { n = 1; next } n && /^[^[:space:]#]/ { n = 0 } n' "$COMPOSE_FILE" \
  | awk '/^  docker_socket_net:/ { d = 1; next } d && /^  [^[:space:]]/ { d = 0 } d' \
  | grep -qE '^    internal: true[[:space:]]*$' \
  || fail "docker-compose.yml networks.docker_socket_net must be 'internal: true'."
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
  "KOVO_WORKER_IMAGE=${WORKER_IMAGE}" 'KOVO_REQUIRE_HARDENED_NODE=1' "DOCKER_HOST=${DOCKER_PROXY_HOST}"; do
  grep -qxF -- "$kv" <<<"$container_env" || fail "server container env is missing '$kv' (compose parity)."
done
container_mounts="$(docker inspect -f '{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{println}}{{end}}' "$CONTAINER")"
grep -qxF -- "volume ${DATA_VOLUME} /data" <<<"$container_mounts" || fail "/data is not the named data volume (compose parity)."
grep -qxF -- "volume ${SCRATCH_VOLUME} /scratch" <<<"$container_mounts" || fail "/scratch is not the named scratch volume (compose parity)."
# Compose parity: kovo never sees the Docker socket; only the docker-proxy sidecar mounts it (read-only).
grep -qF -- 'docker.sock' <<<"$container_mounts" && fail "server container must NOT mount docker.sock (compose routes Docker via docker-proxy)."
docker exec "$CONTAINER" sh -c 'test ! -e /var/run/docker.sock' \
  || fail "/var/run/docker.sock exists inside the server container (compose parity: no direct socket)."
container_networks="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$CONTAINER" | sed '/^$/d' | sort)"
[[ "$container_networks" == "$(printf '%s\n' "$NETWORK" "$PROXY_NETWORK" | sort)" ]] \
  || fail "server container networks drifted (expected exactly $NETWORK + $PROXY_NETWORK)."
[[ "$(docker network inspect -f '{{.Internal}}' "$PROXY_NETWORK")" == "true" ]] \
  || fail "docker_socket_net '$PROXY_NETWORK' must be an internal-only bridge."
proxy_state="$(docker inspect -f '{{.State.Status}} {{.Config.Image}} {{json .HostConfig.Privileged}}' "$PROXY" 2>/dev/null || echo missing)"
[[ "$proxy_state" == "running ${PROXY_IMAGE} false" ]] \
  || { docker logs --tail 25 "$PROXY" 2>&1 | sanitize_stream >&2; fail "docker-proxy sidecar is not running unprivileged from $PROXY_IMAGE (got '$proxy_state')."; }
proxy_env="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$PROXY")"
for kv in "${PROXY_ENV[@]}"; do
  grep -qxF -- "$kv" <<<"$proxy_env" || fail "docker-proxy sidecar env is missing '$kv' (compose parity)."
done
proxy_mounts="$(docker inspect -f '{{range .Mounts}}{{.Type}} {{.Source}} {{.Destination}} rw={{.RW}}{{println}}{{end}}' "$PROXY" | sed '/^$/d')"
[[ "$proxy_mounts" == "bind /var/run/docker.sock /var/run/docker.sock rw=false" ]] \
  || fail "docker-proxy must mount ONLY /var/run/docker.sock read-only (got: $(tr '\n' ';' <<<"$proxy_mounts"))."
proxy_networks="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$PROXY" | sed '/^$/d')"
[[ "$proxy_networks" == "$PROXY_NETWORK" ]] || fail "docker-proxy must sit ONLY on the internal docker_socket_net."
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
say "docker-compose.yml topology parity OK (docker-proxy $PROXY_IMAGE EXEC=0 + docker.sock:ro on internal docker_socket_net, kovo DOCKER_HOST=$DOCKER_PROXY_HOST with no docker.sock, /data, /scratch, KOVO_WORKER_SCRATCH_VOLUME, PORT=8000, 0.0.0.0, USER 10001, no-new-privileges + chromium-seccomp.json + apparmor=unconfined, cap_drop ALL, shm 512m, init)"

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

# --- 5b. Web-UI production contract: zero internal providers + MODEL_REQUIRED ---------------
# (a) The authenticated Settings page, every asset it (or GET /) references, and the WHOLE built client
#     bundle (lazy chunks included) must not mention any internal benchmark provider.
SETTINGS_HTML="$WORKDIR/settings.html"
settings_code="$("${CURL[@]}" -b "$COOKIE_JAR" -o "$SETTINGS_HTML" -w '%{http_code}' "${BASE_URL}/settings" 2>/dev/null || true)"
[[ "$settings_code" == "200" ]] || fail_with_logs "GET /settings returned HTTP ${settings_code:-none} (expected 200)."
grep -qi '<html' "$SETTINGS_HTML" || fail_with_logs "GET /settings did not return an HTML document."
UI_ASSET_DIR="$WORKDIR/ui-assets"
mkdir -p "$UI_ASSET_DIR"
mapfile -t UI_ASSETS < <(grep -ohE '/assets/[A-Za-z0-9._-]+\.(js|css)' "$SETTINGS_HTML" "$HOME_HTML" | sort -u | head -n 128)
(( ${#UI_ASSETS[@]} >= 2 )) || fail_with_logs "GET /settings + GET / reference no client assets."
for asset in "${UI_ASSETS[@]}"; do
  asset_code="$("${CURL[@]}" -b "$COOKIE_JAR" -o "$UI_ASSET_DIR/${asset##*/}" -w '%{http_code}' "${BASE_URL}${asset}" 2>/dev/null || true)"
  [[ "$asset_code" == "200" ]] || fail_with_logs "GET $asset returned HTTP ${asset_code:-none} (expected 200)."
done
PROVIDER_GREP=()
for needle in "${INTERNAL_PROVIDER_STRINGS[@]}"; do PROVIDER_GREP+=(-e "$needle"); done
if leaked="$(grep -rliF "${PROVIDER_GREP[@]}" "$SETTINGS_HTML" "$HOME_HTML" "$UI_ASSET_DIR" 2>/dev/null)"; then
  fail "internal benchmark provider strings are served by the web UI: $(xargs -n1 basename <<<"$leaked" | head -n 5 | tr '\n' ' ')"
fi
bundle_files="$(docker exec "$CONTAINER" sh -c 'find /app/build/client -type f | wc -l' | tr -d ' ')"
[[ "$bundle_files" =~ ^[0-9]+$ ]] && (( bundle_files >= 2 )) || fail "could not enumerate the built client bundle (/app/build/client)."
if leaked="$(docker exec "$CONTAINER" grep -rliF "${PROVIDER_GREP[@]}" /app/build/client 2>/dev/null)"; then
  fail "internal benchmark provider strings are shipped in the built client bundle: $(xargs -n1 basename <<<"$leaked" | head -n 5 | tr '\n' ' ')"
fi
say "Web UI ships 0 internal provider strings (GET /settings + ${#UI_ASSETS[@]} served assets + ${bundle_files} built client files)"

# (b) With 0 model profiles, the REAL `createRun` server function (the New Run sheet's RPC) must fail
#     closed with MODEL_REQUIRED and persist nothing: non-LLM scans are unreachable from the web UI. The
#     function id comes from the production server manifest; the payload is seroval-encoded exactly like
#     the TanStack Start client (`toJSONAsync({ data })`).
if ! create_run_req="$(docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e '
  const fs = await import("node:fs")
  const { randomUUID } = await import("node:crypto")
  const { toJSONAsync } = await import("seroval")
  const manifest = fs.readFileSync("/app/build/server/server.js", "utf8")
  const ids = [...manifest.matchAll(/"([0-9a-f]{64})":\s*\{\s*functionName:\s*"createRun_createServerFn_handler"/g)].map(m => m[1])
  if (ids.length !== 1) { console.log(`FAIL expected 1 createRun server function id in the manifest, found ${ids.length}`); process.exit(1) }
  const data = { requestId: randomUUID(), projectId: randomUUID(), goal: "kovo prod smoke: MODEL_REQUIRED gate" }
  console.log(ids[0])
  console.log(JSON.stringify(await toJSONAsync({ data })))
' 2>&1)"; then
  fail "could not resolve the createRun server function ($(grep -m1 '^FAIL' <<<"$create_run_req" || tail -n 1 <<<"$create_run_req" | cut -c1-200))."
fi
CREATE_RUN_FN="$(sed -n 1p <<<"$create_run_req")"
[[ "$CREATE_RUN_FN" =~ ^[0-9a-f]{64}$ ]] || fail "createRun server function id is malformed."
sed -n 2p <<<"$create_run_req" >"$WORKDIR/create-run.json"
CREATE_RUN_OUT="$WORKDIR/create-run.out"
CREATE_RUN_HEADERS="$WORKDIR/create-run.headers"
create_code="$("${CURL[@]}" -b "$COOKIE_JAR" -X POST \
  -H 'content-type: application/json' -H 'accept: application/json' -H 'x-tsr-serverFn: true' \
  -H "origin: ${BASE_URL}" -H 'sec-fetch-site: same-origin' \
  --data-binary @"$WORKDIR/create-run.json" -D "$CREATE_RUN_HEADERS" -o "$CREATE_RUN_OUT" -w '%{http_code}' \
  "${BASE_URL}/_serverFn/${CREATE_RUN_FN}" 2>/dev/null || true)"
# TanStack Start answers a THROWN server-function error as a seroval-serialized `{ error }` envelope
# (`x-tss-serialized: true`, `$TSR/Error`), never a created run; auth/CSRF rejections (401/403) would
# mean the gate was never reached.
[[ "$create_code" =~ ^(200|4[0-9][0-9]|5[0-9][0-9])$ && "$create_code" != "401" && "$create_code" != "403" ]] \
  || fail_with_logs "createRun with 0 model profiles returned HTTP ${create_code:-none} (expected the server-function error envelope)."
grep -qiE '^x-tss-serialized: *true' "$CREATE_RUN_HEADERS" \
  || fail_with_logs "createRun response is not a serialized server-function response (HTTP $create_code)."
grep -qF '"k":["error"]' "$CREATE_RUN_OUT" && grep -qF '$TSR/Error' "$CREATE_RUN_OUT" \
  || fail_with_logs "createRun with 0 model profiles did not fail closed (no serialized error envelope, HTTP $create_code)."
grep -qF '"s":"MODEL_REQUIRED: ' "$CREATE_RUN_OUT" \
  || fail_with_logs "createRun with 0 model profiles failed closed for a reason other than MODEL_REQUIRED (HTTP $create_code)."
if ! gate_check="$(docker exec "$CONTAINER" node -e '
  const { DatabaseSync } = require("node:sqlite")
  const db = new DatabaseSync("/data/kovo.sqlite", { readOnly: true })
  const models = db.prepare("SELECT COUNT(*) AS n FROM model_profiles").get().n
  const runs = db.prepare("SELECT COUNT(*) AS n FROM runs").get().n
  if (models !== 0 || runs !== 0) { console.log(`FAIL model_profiles=${models} runs=${runs} (expected 0 / 0)`); process.exit(1) }
  console.log("ok")
' 2>&1)"; then
  fail "MODEL_REQUIRED gate: $(grep -m1 '^FAIL' <<<"$gate_check" || tail -n 1 <<<"$gate_check" | cut -c1-200)"
fi
say "Web RPC createRun with 0 model profiles -> serialized MODEL_REQUIRED error (HTTP $create_code, 0 runs persisted)"

# --- 6. Hardened CLI sanity (loads the full runtime import graph under --omit=dev) ---------
if ! cli_out="$(timeout 60 docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts --help 2>&1)"; then
  printf '%s\n' "$cli_out" | grep -E '^\[kovo\]|Error' | head -n 5 | cut -c1-200 >&2 || true
  fail "'scripts/cli.ts --help' exited non-zero inside the container."
fi
grep -q 'Exit Codes:' <<<"$cli_out" || fail "'scripts/cli.ts --help' did not print the usage text."
say "kovo CLI --help OK"

# --- 7. Container -> docker-proxy (EXEC=0) -> sibling worker ------------------------------
# kovo's ONLY Docker endpoint is DOCKER_HOST=tcp://docker-proxy:2375; wait for the sidecar to answer.
proxy_ready=0
for _ in $(seq 1 40); do
  if docker exec "$CONTAINER" docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
    proxy_ready=1
    break
  fi
  sleep 0.25
done
if [[ "$proxy_ready" -ne 1 ]]; then
  docker logs --tail 25 "$PROXY" 2>&1 | sanitize_stream >&2
  fail_with_logs "server container (UID 10001) cannot reach the Docker API through the docker-proxy sidecar ($DOCKER_PROXY_HOST)."
fi
docker exec "$CONTAINER" docker image inspect "$WORKER_IMAGE" >/dev/null 2>&1 \
  || fail_with_logs "server container cannot see worker image '$WORKER_IMAGE' through the docker-proxy sidecar."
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
  fail "server container failed to spawn a --rm sibling '$WORKER_IMAGE' container through the docker-proxy sidecar."
fi
grep -q "^${SIBLING_MARKER} uid=10001$" <<<"$sibling_out" \
  || fail "sibling worker container did not report the expected marker."
say "sibling worker spawned through docker-proxy $DOCKER_PROXY_HOST (UID 10001, --network none, --read-only)"

# --- 7b. EXEC=0 least privilege: the proxy must refuse exec (and the other disabled APIs) ---------
# Negative control for the zero-exec worker design: a direct `docker -H tcp://docker-proxy:2375 exec`
# from inside kovo must be rejected with HTTP 403, as must VOLUMES=0 / NETWORKS=0 API calls, while the
# allowed surface (version above, containers/images) keeps working.
expect_proxy_403() {
  local label="$1" out rc
  shift
  set +e
  out="$(timeout 30 docker exec "$CONTAINER" docker -H "$DOCKER_PROXY_HOST" "$@" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]] || ! grep -qiE '403|forbidden' <<<"$out"; then
    printf '%s
' "$out" | tail -n 3 | sanitize_stream >&2
    fail "docker-proxy did not reject '$label' with HTTP 403 (rc=$rc): ${label%% *}=0 is not enforced."
  fi
}
expect_proxy_403 'EXEC docker exec' exec "$CONTAINER" true
expect_proxy_403 'VOLUMES docker volume ls' volume ls
expect_proxy_403 'NETWORKS docker network ls' network ls
say "docker-proxy least privilege OK (docker -H $DOCKER_PROXY_HOST exec / volume ls / network ls -> HTTP 403)"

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

  # Negative control (pure-v9 Stage 1): a live scan with 0 model profiles must fail fast with
  # V9_MODEL_REQUIRED (exit 1, run failed, one v9.option7.unconfigured event) -- never a silent zero-LLM
  # fallback. This mirrors the Web RPC MODEL_REQUIRED gate above for the CLI surface.
  say "running kovo scan WITHOUT --no-llm on 0 model profiles (expect V9_MODEL_REQUIRED fail-fast)..."
  MODEL_REQUIRED_LOG="$WORKDIR/scan-model-required.log"
  set +e
  timeout $(( SCAN_TIMEOUT_SEC + 60 )) docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w /app "$CONTAINER" \
    node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts scan --local-lab \
      --origin "http://${FIXTURE_ALIAS}:${FIXTURE_PORT}" \
      --timeout-sec "$SCAN_TIMEOUT_SEC" \
      --output-dir "$SMOKE_OUT_MODEL_REQUIRED" >"$MODEL_REQUIRED_LOG" 2>&1
  mr_rc=$?
  set -e
  if [[ "$mr_rc" -ne 1 ]]; then
    tail -n 15 "$MODEL_REQUIRED_LOG" | sanitize_stream >&2
    fail_with_logs "kovo scan without --no-llm on 0 model profiles exited $mr_rc (expected 1: V9_MODEL_REQUIRED)."
  fi
  if ! mr_check="$(docker exec -w /app "$CONTAINER" node -e '
    const fs = require("node:fs")
    const path = require("node:path")
    const { DatabaseSync } = require("node:sqlite")
    const out = process.argv[1]
    const fail = msg => { console.log("FAIL " + msg); process.exit(1) }
    const s = JSON.parse(fs.readFileSync(path.join(out, "summary.json"), "utf8"))
    if (s.status !== "failed") fail("summary.json status=" + s.status + " (expected failed)")
    const db = new DatabaseSync(path.join(out, "data", "kovo.sqlite"), { readOnly: true })
    const n = db.prepare("SELECT COUNT(*) AS n FROM events WHERE run_id = ? AND kind = ? AND message LIKE ?").get(s.runId, "v9.option7.unconfigured", "V9_MODEL_REQUIRED%").n
    if (n < 1) fail("no v9.option7.unconfigured V9_MODEL_REQUIRED event recorded")
    console.log("ok")
  ' "$SMOKE_OUT_MODEL_REQUIRED" 2>&1)"; then
    mr_reason="$(grep -m1 '^FAIL' <<<"$mr_check" || tail -n 1 <<<"$mr_check")"
    fail "V9_MODEL_REQUIRED negative control: $(sanitize_stream <<<"$mr_reason" | sed 's/^  | //')"
  fi
  say "kovo scan without --no-llm on 0 model profiles -> V9_MODEL_REQUIRED fail-fast (exit 1, run failed)"

  # --no-llm runs Execution's zero-LLM path (no model profile in this fresh store): the v10 matrix sweep, which is
  # default-ON since cf62a8cf (KOVO_V10_MATRIX_SWEEP=0 opts out back to the legacy deterministic floor).
  # KOVO_ALLOW_LOCAL_LAB=1 is scoped to this CLI process only (http/port origin on a private bridge).
  say "running 0-LLM kovo scan --local-lab --no-llm --origin http://${FIXTURE_ALIAS}:${FIXTURE_PORT} inside the production container..."
  SCAN_LOG="$WORKDIR/scan.log"
  scan_started="$(date +%s)"
  set +e
  timeout $(( SCAN_TIMEOUT_SEC + 60 )) docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w /app "$CONTAINER" \
    node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts scan --local-lab --no-llm \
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

  # --- 9. kovo's own LinuxWorkerBackend spawns a real sibling worker session (EXEC=0 proxy) ---
  # Shared probe helpers (prepended to the step 9 + 9b probes): every Docker CLI call LinuxWorkerBackend
  # makes goes through the production runner (DOCKER_HOST=docker-proxy) and is recorded so the probe can
  # prove 0 `docker exec` calls and 0 HTTP 403s; /dev/shm + /scratch snapshots catch leaked host dirs.
  PROBE_PRELUDE='
    const { execFileSync } = await import("node:child_process")
    const fs = await import("node:fs")
    const { createHash } = await import("node:crypto")
    const { LinuxWorkerBackend, dockerCliRunner } = await import("/app/src/server/runtime/sandbox/worker-backend.ts")
    const fail = msg => { throw new Error("FAIL " + msg) }
    const docker = args => execFileSync("docker", args, { encoding: "utf8" })
    const sha256 = text => createHash("sha256").update(text).digest("hex")
    const dockerCalls = []
    let forbidden = 0
    const countingRunner = async (args, signal, input) => {
      dockerCalls.push([...args])
      try { return await dockerCliRunner(args, signal, input) } catch (err) {
        if (/\b403\b|forbidden/i.test(String(err?.message ?? err))) forbidden++
        throw err
      }
    }
    const execCalls = () => dockerCalls.filter(a => a[0] === "exec" || (a[0] === "container" && a[1] === "exec")).length
    const snapshot = () => ["/dev/shm", "/scratch"].flatMap(root => {
      try { return fs.readdirSync(root).map(name => `${root}/${name}`) } catch { return [] }
    }).sort()
    const leakedDirs = before => snapshot().filter(entry => !before.includes(entry))
    const assertHardenedWorker = (c, expectedImage, scratchVolume) => {
      if (c.Config.Image !== expectedImage) fail(`worker image ${c.Config.Image}`)
      if (c.Config.User !== "10001:10001") fail(`worker user ${c.Config.User}`)
      if (c.HostConfig.NetworkMode !== "none") fail(`worker network ${c.HostConfig.NetworkMode}`)
      if (c.HostConfig.ReadonlyRootfs !== true) fail("worker rootfs is writable")
      if (c.HostConfig.Privileged) fail("worker is privileged")
      if (!(c.HostConfig.CapDrop || []).includes("ALL")) fail("worker does not drop ALL capabilities")
      if (!(c.HostConfig.SecurityOpt || []).some(o => o.startsWith("no-new-privileges"))) fail("worker lacks no-new-privileges")
      if (c.Mounts.some(m => m.Destination === "/var/run/docker.sock" || m.Source === "/var/run/docker.sock")) fail("worker can see docker.sock")
      if (!c.Mounts.some(m => m.Type === "volume" && m.Name === scratchVolume)) fail("worker does not mount the KOVO_WORKER_SCRATCH_VOLUME subpath")
      if (!c.Mounts.some(m => m.Destination === "/kovo-ipc" && m.Type === "volume" && m.Name === scratchVolume && m.RW)) fail("worker lacks the writable /kovo-ipc spill mount on the scratch volume")
      if (!(c.Config.Env || []).includes("KOVO_IPC_DIR=/kovo-ipc")) fail("worker does not spill to KOVO_IPC_DIR=/kovo-ipc")
    }
  '
  ASSIGNMENT_ID="$(cat /proc/sys/kernel/random/uuid)"
  [[ "$ASSIGNMENT_ID" =~ ^[0-9a-f-]{36}$ ]] || fail "could not mint an assignment id."
  say "opening a real kovo worker session via LinuxWorkerBackend through the EXEC=0 docker-proxy (${SPILL_BYTES}-byte /kovo-ipc spill)..."
  if ! session_out="$(timeout 120 docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e "$PROBE_PRELUDE"'
    const [assignmentId, expectedImage, scratchVolume, spillBytesRaw] = process.argv.slice(1)
    process.env.KOVO_WARM_WORKERS = "0"
    const spillBytes = Number(spillBytesRaw)
    if (!(spillBytes > 64 * 1024)) fail("spill payload must exceed 64 KiB")
    const byLabel = flag => docker(["ps", flag, "--no-trunc", "--filter", `label=dev.kovo.assignment=${assignmentId}`]).split("\n").filter(Boolean)
    const before = snapshot()
    const backend = new LinuxWorkerBackend({ workspace: { id: "kovo-prod-smoke", directory: process.env.KOVO_DATA_DIR || "/data" }, dockerRunner: countingRunner })
    const session = await backend.openSession(assignmentId, AbortSignal.timeout(60_000))
    const canary = "kovo-prod-smoke-canary"
    // Benign, deterministic hex canary well past IPC_SPILL_THRESHOLD (48 KiB): the bridge must spill the
    // response to /kovo-ipc and the host must hydrate it with size + SHA-256 verification.
    const spill = Array.from({ length: Math.ceil(spillBytes / 64) }, (_, i) => sha256("kovo-spill-" + i)).join("").slice(0, spillBytes)
    let spillOk = false
    try {
      const staged = await session.stage("smoke.txt", canary, AbortSignal.timeout(30_000))
      const ids = byLabel("-q")
      if (ids.length !== 1) fail(`expected exactly 1 running worker container, found ${ids.length}`)
      assertHardenedWorker(JSON.parse(docker(["inspect", ids[0]]))[0], expectedImage, scratchVolume)
      const res = await session.exec(`wc -c < ${staged} > /work/out.txt`, ["out.txt"], AbortSignal.timeout(30_000))
      const execOut = String(res.outputs["out.txt"] ?? "").trim()
      if (res.exitCode !== 0 || execOut !== String(canary.length)) fail(`worker exec exit=${res.exitCode}`)
      const stagedSpill = await session.stage("spill.txt", spill, AbortSignal.timeout(30_000))
      const big = await session.exec(`cat ${stagedSpill} > /work/spill.txt && cat ${stagedSpill}`, ["spill.txt"], AbortSignal.timeout(60_000), 30_000)
      if (big.exitCode !== 0) fail(`spill exec exit=${big.exitCode}`)
      if (big.stdout.length !== spillBytes || sha256(big.stdout) !== sha256(spill)) fail(`spilled stdout mismatch (${big.stdout.length} bytes)`)
      const spilledFile = String(big.outputs["spill.txt"] ?? "")
      if (spilledFile.length !== spillBytes || sha256(spilledFile) !== sha256(spill)) fail(`spilled output file mismatch (${spilledFile.length} bytes)`)
      const alive = await session.exec("echo still-alive", [], AbortSignal.timeout(30_000), 10_000)
      if (alive.exitCode !== 0 || !/still-alive/.test(alive.stdout)) fail("worker session died after the spilled response")
      spillOk = true
    } finally {
      await session.close()
    }
    const left = byLabel("-aq")
    if (left.length) fail(`${left.length} worker container(s) left after session.close()`)
    if (!spillOk) fail("spill leg did not complete")
    if (execCalls()) fail(`${execCalls()} docker exec call(s) issued (docker-proxy has EXEC=0)`)
    if (forbidden) fail(`${forbidden} Docker API call(s) answered HTTP 403 by docker-proxy`)
    const leaked = leakedDirs(before)
    if (leaked.length) fail(`${leaked.length} leaked /dev/shm or /scratch dir(s): ${leaked.slice(0, 3).join(" ")}`)
    console.log(`KOVO_WORKER_SESSION_OK image=${expectedImage} uid=10001 network=none scratch=volume spill=${spillBytes} sha256=ok dockerCalls=${dockerCalls.length} exec=0 http403=0 leakedDirs=0`)
  ' "$ASSIGNMENT_ID" "$WORKER_IMAGE" "$SCRATCH_VOLUME" "$SPILL_BYTES" 2>&1)"; then
    printf '%s\n' "$session_out" | grep -E 'FAIL|Error|fail' | head -n 5 | sanitize_stream >&2
    fail_with_logs "kovo LinuxWorkerBackend could not run a real sibling worker session through the EXEC=0 docker-proxy."
  fi
  grep -q '^KOVO_WORKER_SESSION_OK ' <<<"$session_out" || fail "worker session probe did not report success."
  say "kovo LinuxWorkerBackend session through docker-proxy EXEC=0 OK: $(grep -m1 '^KOVO_WORKER_SESSION_OK ' <<<"$session_out" | sed 's/^KOVO_WORKER_SESSION_OK //')"

  # --- 9b. Real kovo_verify warm verify session through the EXEC=0 proxy ----------------------
  # A VerifyRpcServer (Unix socket on the scratch volume) brokers a benign canary request to the clean
  # fixture; the per-run RunContainerPool serves the attempt from ONE attached `bridge.ts --session`
  # container (no keepalive exec), returns a > 64 KiB spilled verify output via /kovo-ipc, and a second
  # attempt must REUSE that container. Eviction must leave 0 containers and 0 host dirs behind.
  say "running a real kovo_verify warm verify session through the EXEC=0 docker-proxy..."
  if ! verify_out="$(timeout 180 docker exec -e KOVO_ALLOW_LOCAL_LAB=1 -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" --input-type=module -e "$PROBE_PRELUDE"'
    const [runId, expectedImage, scratchVolume, origin, spillBytesRaw] = process.argv.slice(1)
    delete process.env.KOVO_WARM_WORKERS
    const spillBytes = Number(spillBytesRaw)
    const { randomUUID } = await import("node:crypto")
    const { RequestBroker } = await import("/app/src/server/boundary/transport/broker.ts")
    const { VerifyRpcServer } = await import("/app/src/server/verify/rpc/verify-rpc.ts")
    const { evaluateClaims } = await import("/app/src/server/verify-claims.ts")
    const port = Number(new URL(origin).port)
    const grant = {
      origin, tier: 2, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 20,
      personas: new Map(), canRead: candidate => candidate === origin, audit: () => {},
    }
    const byRun = flag => docker(["ps", flag, "--no-trunc", "--filter", `label=dev.kovo.run=${runId}`]).split("\n").filter(Boolean)
    const before = snapshot()
    const backend = new LinuxWorkerBackend({ runId, workspace: { id: "kovo-prod-smoke", directory: process.env.KOVO_DATA_DIR || "/data" }, dockerRunner: countingRunner })
    const canaryScript = `
import { defineVerification, runVerification } from "./kovo_verify.ts"

runVerification(defineVerification({
  async verify(ctx) {
    const home = await ctx.http("/")
    ctx.expect.status(home, 200)
    return ctx.result({ title: "kovo prod smoke benign canary", severity: "info" })
  },
}))
`
    const attempt = async (server, code, nonce) => {
      const session = await backend.openSession(randomUUID(), AbortSignal.timeout(90_000), { rpcMountDir: server.hostDir, runId })
      try {
        if (typeof session.verifyScript !== "function") fail("worker session does not expose verifyScript")
        return await session.verifyScript({ runtime: "ts", nonce, code }, AbortSignal.timeout(90_000))
      } finally {
        await session.close()
      }
    }
    const servers = []
    const startServer = async () => {
      const server = new VerifyRpcServer({ broker: new RequestBroker(), grant, runId, assignmentId: randomUUID(), targetOrigins: [origin] })
      servers.push(server)
      await server.start()
      if (!server.hostDir.startsWith("/scratch/")) fail("verify RPC dir is not on the shared scratch volume")
      return server
    }
    let summary = ""
    try {
      const first = await startServer()
      const proof = await attempt(first, canaryScript, first.nonce)
      if (proof.exitCode !== 0) fail(`kovo_verify canary exit=${proof.exitCode}`)
      const oracle = evaluateClaims(first.transcript, proof.result?.claims ?? [])
      if (!oracle.passed) fail("kovo_verify transcript oracle rejected the benign canary: " + oracle.failures.slice(0, 2).join("; "))
      if (first.transcript.size < 1) fail("kovo_verify recorded no brokered exchange")
      const ids = byRun("-q")
      if (ids.length !== 1) fail(`expected exactly 1 warm verify container for the run, found ${ids.length}`)
      const [c] = JSON.parse(docker(["inspect", ids[0]]))
      assertHardenedWorker(c, expectedImage, scratchVolume)
      if (!(c.Config.Cmd || []).includes("--session")) fail("verify container is not an attached bridge --session")
      const second = await startServer()
      const big = await attempt(second, `console.log("k".repeat(${spillBytes}))\n`, second.nonce)
      if (big.exitCode !== 0) fail(`spilled kovo_verify exit=${big.exitCode}`)
      if (big.stdout.trim().length !== spillBytes) fail(`spilled kovo_verify stdout ${big.stdout.trim().length} bytes (expected ${spillBytes})`)
      const again = byRun("-q")
      if (again.length !== 1 || again[0] !== ids[0]) fail("second kovo_verify attempt did not reuse the warm verify container")
      const stats = backend.runVerifyPoolStats
      if (stats.verifyContainersCreated !== 1 || stats.verifyAttemptsReused < 1) fail(`verify pool created=${stats.verifyContainersCreated} reused=${stats.verifyAttemptsReused}`)
      summary = `exchanges=${first.transcript.size} oracle=passed spill=${spillBytes} verifyContainers=${stats.verifyContainersCreated} reused=${stats.verifyAttemptsReused}`
    } finally {
      await backend.evictRunWarmPool(runId).catch(() => undefined)
      await backend.closeWarmPool().catch(() => undefined)
      for (const server of servers) await server.close().catch(() => undefined)
    }
    const left = byRun("-aq")
    if (left.length) fail(`${left.length} verify container(s) left after evicting the run`)
    if (execCalls()) fail(`${execCalls()} docker exec call(s) issued (docker-proxy has EXEC=0)`)
    if (forbidden) fail(`${forbidden} Docker API call(s) answered HTTP 403 by docker-proxy`)
    const leaked = leakedDirs(before)
    if (leaked.length) fail(`${leaked.length} leaked /dev/shm or /scratch dir(s): ${leaked.slice(0, 3).join(" ")}`)
    console.log(`KOVO_VERIFY_SESSION_OK ${summary} dockerCalls=${dockerCalls.length} exec=0 http403=0 leakedContainers=0 leakedDirs=0`)
    process.exit(0)
  ' "$VERIFY_RUN_ID" "$WORKER_IMAGE" "$SCRATCH_VOLUME" "http://${FIXTURE_ALIAS}:${FIXTURE_PORT}" "$SPILL_BYTES" 2>&1)"; then
    printf '%s\n' "$verify_out" | grep -E 'FAIL|Error|fail' | head -n 5 | sanitize_stream >&2
    fail_with_logs "kovo_verify warm verify session failed through the EXEC=0 docker-proxy."
  fi
  grep -q '^KOVO_VERIFY_SESSION_OK ' <<<"$verify_out" || fail "kovo_verify probe did not report success."
  [[ -z "$(docker ps -aq --filter "label=dev.kovo.run=${VERIFY_RUN_ID}")" ]] \
    || fail "kovo_verify left verify containers behind (host view)."
  say "kovo_verify warm verify session through docker-proxy EXEC=0 OK: $(grep -m1 '^KOVO_VERIFY_SESSION_OK ' <<<"$verify_out" | sed 's/^KOVO_VERIFY_SESSION_OK //')"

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
  say "--quick: skipping E2E legs (0-LLM scan, real worker session + spill, kovo_verify, browser-sandbox-e2e, SSR run viewer)"
fi

# --- 12. Server stayed healthy -------------------------------------------------------------
state="$(container_state)"
restarts="$(docker inspect -f '{{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo '?')"
[[ "$state" == "running" && "$restarts" == "0" ]] \
  || fail_with_logs "server container ended in state '$state' with $restarts restarts."
proxy_final="$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$PROXY" 2>/dev/null || echo missing)"
[[ "$proxy_final" == "running 0" ]] || fail "docker-proxy sidecar ended as '$proxy_final' (expected running with 0 restarts)."
final_health="$("${CURL[@]}" -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null || true)"
[[ "$final_health" == "200" ]] || fail_with_logs "GET /health returned ${final_health:-none} after the E2E legs."

say "PASS ($KOVO_IMAGE + $WORKER_IMAGE via $PROXY_IMAGE EXEC=0, $(( $(date +%s) - START_TS ))s)"
