#!/usr/bin/env bash
# Hermetic (zero-LLM, ~20–30s once images exist) boot smoke for the PRODUCTION `kovo` server image.
# Shared by `.github/workflows/verify.yml` (docker-and-boundaries) and the pre-tag `candidate-smoke`
# job in `.github/workflows/release.yml`, so a broken container fails before any tag or :latest move.
#
# Proves, against locally built images (nothing is pulled or pushed):
#   1. the image is the hardened runtime: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, --omit=dev deps;
#   2. the server boots with /var/run/docker.sock mounted (+ --group-add <socket gid>) and
#      KOVO_WORKER_IMAGE=<worker-image>, and `GET /health` returns 200 (fail fast with sanitized logs);
#   3. the owner bootstrap handshake works and the SSR homepage `GET /` returns 200 non-empty HTML;
#   4. the CLI (`scripts/cli.ts --help`) loads its full static import graph under the Node hardening flags;
#   5. the server container can drive Docker over the mounted socket: `docker image inspect <worker-image>`
#      and a `--rm` hardened sibling worker container (UID 10001, --read-only, --network none,
#      --cap-drop ALL, no-new-privileges). The worker's own bridge handshake is covered by
#      scripts/docker-smoke.sh and is intentionally not repeated here.
#
# Usage:
#   bash scripts/docker-prod-smoke.sh [--kovo-image <image>] [--worker-image <image>]
#                                     [--boot-timeout <sec>] [--dry-run] [--help]
#   newgrp docker -c 'bash scripts/docker-prod-smoke.sh'
set -euo pipefail

KOVO_IMAGE="kovo-ci-smoke:local"
WORKER_IMAGE="kovo-worker:local"
BOOT_TIMEOUT_SEC=45
DRY_RUN=0
NODE_HARDENING_FLAGS=(
  --disable-proto=delete
  --enable-experimental-regexp-engine-on-excessive-backtracks
  --regexp-backtracks-before-fallback=10000
)
# The server allowlists Host 127.0.0.1:<PORT>; curl reaches the ephemeral host port via --connect-to.
CONTAINER_PORT=8000

usage() {
  cat <<'EOF'
Usage: bash scripts/docker-prod-smoke.sh [options]

Hermetic, zero-LLM production container boot smoke for the kovo server image.

Options:
  --kovo-image <image>     Production kovo server image to boot (default: kovo-ci-smoke:local)
  --worker-image <image>   kovo-worker image for KOVO_WORKER_IMAGE + sibling spawn (default: kovo-worker:local)
  --boot-timeout <sec>     Max seconds to wait for GET /health == 200 (default: 45)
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
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown argument: $1" ;;
  esac
done

IMAGE_RE='^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$'
[[ "$KOVO_IMAGE" =~ $IMAGE_RE ]] || fail "invalid --kovo-image reference: $KOVO_IMAGE"
[[ "$WORKER_IMAGE" =~ $IMAGE_RE ]] || fail "invalid --worker-image reference: $WORKER_IMAGE"
[[ "$BOOT_TIMEOUT_SEC" =~ ^[1-9][0-9]{0,3}$ ]] || fail "--boot-timeout must be a positive integer (seconds)"

RUN_ID="kovo-prod-smoke-$$-${RANDOM}"
CONTAINER="$RUN_ID"
LABEL_KEY="kovo.ci-prod-smoke"
LABEL="${LABEL_KEY}=${RUN_ID}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
Docker prod smoke plan
  kovo image:     $KOVO_IMAGE
  worker image:   $WORKER_IMAGE
  container:      $CONTAINER (label $LABEL)
  boot timeout:   ${BOOT_TIMEOUT_SEC}s
  1. Assert image config: USER 10001, KOVO_REQUIRE_HARDENED_NODE=1, no dev deps (--omit=dev).
  2. docker run -d -v /var/run/docker.sock:/var/run/docker.sock --group-add <socket gid>
       -e KOVO_WORKER_IMAGE=$WORKER_IMAGE -p 127.0.0.1::$CONTAINER_PORT $KOVO_IMAGE
  3. Poll GET /health until 200 (fail fast with sanitized last 25 log lines).
  4. Bootstrap handshake (secret read via docker exec, never printed), then GET / == 200 HTML.
  5. docker exec: node ${NODE_HARDENING_FLAGS[*]} scripts/cli.ts --help
  6. docker exec: docker image inspect $WORKER_IMAGE + --rm hardened sibling worker container.
  7. Assert server still running with zero restarts; trap removes container, siblings, temp dir.
DRY RUN: no containers started.
EOF
  exit 0
fi

WORKDIR=""
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  local leftovers
  leftovers="$(docker ps -aq --filter "label=${LABEL}" 2>/dev/null || true)"
  if [[ -n "$leftovers" ]]; then
    # shellcheck disable=SC2086
    docker rm -f $leftovers >/dev/null 2>&1 || true
  fi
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
sanitized_logs() {
  docker logs --tail 25 "$CONTAINER" 2>&1 \
    | tr -d '\r' \
    | sed -E \
        -e 's#[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]"<>]+#<url>#g' \
        -e 's#(bearer|basic)[[:space:]]+[^[:space:]]+#\1 <redacted>#Ig' \
        -e 's#((authorization|token|secret|password|passwd|api[_-]?key|cookie|bootstrap)["]?[[:space:]]*[:=][[:space:]]*)[^[:space:],;&]+#\1<redacted>#Ig' \
        -e 's#[A-Za-z0-9_+/=-]{32,}#<redacted>#g' \
    | tr -cd '[:print:]\n' \
    | cut -c1-200 \
    | sed 's/^/  | /' || true
}

fail_with_logs() {
  echo "DOCKER PROD SMOKE FAIL: $*" >&2
  echo "docker-prod-smoke: last 25 server log lines (sanitized):" >&2
  sanitized_logs >&2
  exit 1
}

container_state() {
  docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || echo missing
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
SOCK_GID="$(stat -c '%g' /var/run/docker.sock)"
[[ "$SOCK_GID" =~ ^[0-9]+$ ]] || fail "could not resolve docker socket GID."

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-prod-smoke.XXXXXX")"
chmod 700 "$WORKDIR"

# --- 1. Hardened image config --------------------------------------------------------------
say "checking hardened image config of $KOVO_IMAGE..."
image_user="$(docker image inspect -f '{{.Config.User}}' "$KOVO_IMAGE")"
[[ "$image_user" == "10001:10001" || "$image_user" == "10001" ]] \
  || fail "image '$KOVO_IMAGE' must run as USER 10001 (got '${image_user:-root}')."
docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$KOVO_IMAGE" \
  | grep -qx 'KOVO_REQUIRE_HARDENED_NODE=1' \
  || fail "image '$KOVO_IMAGE' must set KOVO_REQUIRE_HARDENED_NODE=1."

# --- 2. Boot the production server with the docker socket mounted -------------------------
say "booting $KOVO_IMAGE (docker.sock mounted, --group-add $SOCK_GID, KOVO_WORKER_IMAGE=$WORKER_IMAGE)..."
docker run -d --name "$CONTAINER" --label "$LABEL" --restart no \
  -p "127.0.0.1::${CONTAINER_PORT}" \
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$SOCK_GID" \
  -e KOVO_WORKER_IMAGE="$WORKER_IMAGE" \
  -e KOVO_WORKER_AUTO_PULL=0 \
  "$KOVO_IMAGE" >/dev/null \
  || fail "docker run failed for '$KOVO_IMAGE'."

HOST_PORT=""
for _ in 1 2 3 4 5; do
  HOST_PORT="$(docker port "$CONTAINER" "${CONTAINER_PORT}/tcp" 2>/dev/null | sed -nE 's/^127\.0\.0\.1:([0-9]+)$/\1/p' | head -n 1 || true)"
  [[ -n "$HOST_PORT" ]] && break
  sleep 0.2
done
[[ "$HOST_PORT" =~ ^[0-9]+$ ]] || fail_with_logs "could not resolve the published loopback port."
BASE_URL="http://127.0.0.1:${CONTAINER_PORT}"
CURL=(curl -sS --max-time 10 --connect-to "127.0.0.1:${CONTAINER_PORT}:127.0.0.1:${HOST_PORT}")

health_code=0
deadline=$(( $(date +%s) + BOOT_TIMEOUT_SEC ))
while :; do
  state="$(container_state)"
  if [[ "$state" != "running" ]]; then
    exit_code="$(docker inspect -f '{{.State.ExitCode}}' "$CONTAINER" 2>/dev/null || echo '?')"
    fail_with_logs "server container is '$state' (exit $exit_code) before GET /health returned 200."
  fi
  health_code="$("${CURL[@]}" -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null || true)"
  [[ "$health_code" == "200" ]] && break
  if (( $(date +%s) >= deadline )); then
    fail_with_logs "GET /health did not return 200 within ${BOOT_TIMEOUT_SEC}s (last: ${health_code:-none})."
  fi
  sleep 1
done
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

# --- 3. Owner bootstrap handshake + SSR homepage ------------------------------------------
# The bootstrap secret is a throwaway for this ephemeral container; it is never echoed and is
# handed to curl via a config file on stdin (not argv).
secret="$(docker exec "$CONTAINER" cat /data/bootstrap 2>/dev/null || true)"
[[ "$secret" =~ ^[0-9a-f]{64}$ ]] || fail_with_logs "server did not write a well-formed /data/bootstrap secret."
COOKIE_JAR="$WORKDIR/cookies.txt"
bootstrap_code="$(printf 'url = "%s/?bootstrap=%s"\n' "$BASE_URL" "$secret" \
  | "${CURL[@]}" -K - -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' 2>/dev/null || true)"
unset secret
[[ "$bootstrap_code" == "303" ]] || fail_with_logs "bootstrap handshake returned HTTP ${bootstrap_code:-none} (expected 303)."

HOME_HTML="$WORKDIR/home.html"
ui_code="$("${CURL[@]}" -b "$COOKIE_JAR" -o "$HOME_HTML" -w '%{http_code}' "${BASE_URL}/" 2>/dev/null || true)"
[[ "$ui_code" == "200" ]] || fail_with_logs "GET / returned HTTP ${ui_code:-none} (expected 200)."
[[ -s "$HOME_HTML" ]] || fail_with_logs "GET / returned an empty body."
grep -qi '<html' "$HOME_HTML" || fail_with_logs "GET / did not return an HTML document."
say "GET / -> 200 ($(wc -c <"$HOME_HTML" | tr -d ' ') bytes of HTML)"

# --- 4. Hardened CLI sanity (loads the full runtime import graph under --omit=dev) ---------
if ! cli_out="$(timeout 60 docker exec -w /app "$CONTAINER" node "${NODE_HARDENING_FLAGS[@]}" scripts/cli.ts --help 2>&1)"; then
  printf '%s\n' "$cli_out" | grep -E '^\[kovo\]|Error' | head -n 5 | cut -c1-200 >&2 || true
  fail "'scripts/cli.ts --help' exited non-zero inside the container."
fi
grep -q 'Exit Codes:' <<<"$cli_out" || fail "'scripts/cli.ts --help' did not print the usage text."
say "kovo CLI --help OK"

# --- 5. Container -> host docker socket -> sibling worker ---------------------------------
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

# --- 6. Server stayed healthy ---------------------------------------------------------------
state="$(container_state)"
restarts="$(docker inspect -f '{{.RestartCount}}' "$CONTAINER" 2>/dev/null || echo '?')"
[[ "$state" == "running" && "$restarts" == "0" ]] \
  || fail_with_logs "server container ended in state '$state' with $restarts restarts."

say "PASS ($KOVO_IMAGE + $WORKER_IMAGE, $(( $(date +%s) - START_TS ))s)"
