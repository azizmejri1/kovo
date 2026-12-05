#!/usr/bin/env bash
# ORG-SIM Tier 2 — one-command "Org-in-a-Box" production Docker-Compose E2E twin ($0 LLM, zero external network).
#
# Boots the EXACT production topology (production `kovo` image + `docker-proxy` EXEC=0 + real `kovo-worker`
# sibling containers + docker/chromium-seccomp.json) beside the synthetic AcmeCloud org (`*.acme.test`) and a
# deterministic OpenAI-compatible gateway, under an ISOLATED compose project (`kovo-org-sim-<pid>`, ephemeral
# host port). It then:
#   1. asserts topology (no docker.sock on kovo, DOCKER_HOST=docker-proxy, EXEC denied through the proxy,
#      UID 10001, cap_drop ALL, seccomp + no-new-privileges, Vite-bundled production client);
#   2. drives a full autonomous white-box + authenticated scan through Kovo Web-RPC (/_serverFn/<id>):
#      bootstrap -> saveModel (live connection test) -> createProject -> 3P asset -> personas -> 15 mounted
#      repos -> createRun -> Scope Review (3P host unchecked) -> poll to terminal;
#   3. inspects kovo.sqlite + agent-sessions/*.sqlite ON DISK and host Docker events (real kovo-worker
#      containers spawned for this run);
#   4. runs the non-UTC (America/Los_Angeles) Playwright UI Atlas at 1280x720 light/dark + 390x844 mobile;
#   5. tears down with `docker compose -p <isolated project> down -v` and proves zero leftovers, never touching
#      `kovo-dogfood` (its container ids are snapshotted before and compared after).
#
# Usage:
#   bash scripts/org-in-a-box/run-org-in-a-box.sh [--build] [--keep] [--skip-ui] [--budget-sec 120]
#   (run under `newgrp docker -c '...'` if your shell lacks the docker group)
# Env: ORG_SIM_KOVO_IMAGE (default kovo:org-sim), ORG_SIM_WORKER_IMAGE (default kovo-worker:local),
#      ORG_SIM_PROJECT (default kovo-org-sim-$$; must start with kovo-org-sim), ORG_SIM_OUT_DIR (scorecard dir),
#      ORG_SIM_MIN_CONFIRMED (default 1; set 2 once the kernel confirms a credential-less single-hop export),
#      ORG_SIM_STAGE_PARENT (default /tmp; world-traversable parent for the UID-10001-readable org-sim module mount).
# Exit: 0 all invariants passed, 1 invariant/runtime failure, 2 bad arguments, 3 missing prerequisites.
set -euo pipefail
umask 077

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
COMPOSE_FILE="$DIR/compose.org-in-a-box.yml"
PROJECT="${ORG_SIM_PROJECT:-kovo-org-sim-$$}"
KOVO_IMAGE="${ORG_SIM_KOVO_IMAGE:-kovo:org-sim}"
WORKER_IMAGE="${ORG_SIM_WORKER_IMAGE:-kovo-worker:local}"
BUDGET_SEC=120
WAIT_MS="${ORG_SIM_WAIT_MS:-85000}"
FORCE_BUILD=0
KEEP=0
SKIP_UI=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build) FORCE_BUILD=1; shift ;;
    --keep) KEEP=1; shift ;;
    --skip-ui) SKIP_UI=1; shift ;;
    --budget-sec) BUDGET_SEC="${2:?--budget-sec needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

say() { printf '[org-sim] %s\n' "$*" >&2; }
die() { printf '[org-sim] FAIL: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || { printf '[org-sim] missing prerequisite: %s\n' "$1" >&2; exit 3; }; }

# Hard fence: only ever operate on an isolated org-sim project.
[[ "$PROJECT" =~ ^kovo-org-sim[a-z0-9-]*$ ]] || die "refusing project name '$PROJECT' (must match ^kovo-org-sim[a-z0-9-]*\$)"
[[ "$PROJECT" != *dogfood* ]] || die "refusing to operate on a dogfood project"

need docker; need node; need tar; need git
docker info >/dev/null 2>&1 || { echo "[org-sim] Docker daemon unreachable (try: newgrp docker -c 'bash $0')" >&2; exit 3; }
docker compose version >/dev/null 2>&1 || { echo "[org-sim] 'docker compose' plugin missing" >&2; exit 3; }
[[ -f "$ROOT/docker/chromium-seccomp.json" ]] || { echo "[org-sim] docker/chromium-seccomp.json missing" >&2; exit 3; }

OUT_DIR="${ORG_SIM_OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/kovo-org-sim.XXXXXX")}"
mkdir -p "$OUT_DIR"
SCRATCH_VOLUME="${PROJECT}_scratch"
export ORG_SIM_KOVO_IMAGE="$KOVO_IMAGE" ORG_SIM_WORKER_IMAGE="$WORKER_IMAGE" ORG_SIM_SCRATCH_VOLUME="$SCRATCH_VOLUME"

# Bind-mount readability: acme-org / acme-llm run as UID 10001 with `./:/org:ro`. A checkout created under `umask 077`
# (0700 dirs, 0600 files) is unreadable to that UID and the twin dies with "Cannot find module
# '/org/acme-org-server.mjs'". Stage the zero-dependency org-sim modules into a world-readable copy and bind THAT over
# `/org` via a generated compose override (Compose merges volumes by target; user/read_only/cap_drop/seccomp unchanged).
STAGE_PARENT="${ORG_SIM_STAGE_PARENT:-/tmp}"
first_untraversable() {
  local p="$1"
  while [[ -n "$p" && "$p" != "/" ]]; do
    find "$p" -maxdepth 0 -perm -0001 2>/dev/null | grep -q . || { printf '%s\n' "$p"; return 0; }
    p="$(dirname "$p")"
  done
  return 1
}
ORG_MOUNT_DIR="$(mktemp -d "$STAGE_PARENT/kovo-org-sim-mount.XXXXXX")" \
  || die "cannot create org-sim mount staging dir under '$STAGE_PARENT' (set ORG_SIM_STAGE_PARENT)"
cp "$DIR"/*.mjs "$ORG_MOUNT_DIR/" && chmod 0644 "$ORG_MOUNT_DIR"/*.mjs && chmod 0755 "$ORG_MOUNT_DIR" \
  || { rm -rf "$ORG_MOUNT_DIR"; die "cannot stage org-sim modules into $ORG_MOUNT_DIR"; }
if blocked="$(first_untraversable "$ORG_MOUNT_DIR")"; then
  rm -rf "$ORG_MOUNT_DIR"
  die "org-sim mount '$ORG_MOUNT_DIR' is unreadable to the twin's UID 10001: '$blocked' lacks o+x (set ORG_SIM_STAGE_PARENT to a world-traversable dir)"
fi
ORG_MOUNT_OVERRIDE="$OUT_DIR/compose.org-mount.override.yml"
cat >"$ORG_MOUNT_OVERRIDE" <<YAML
services:
  acme-org:
    volumes:
      - "$ORG_MOUNT_DIR:/org:ro"
  acme-llm:
    volumes:
      - "$ORG_MOUNT_DIR:/org:ro"
YAML
COMPOSE=(docker compose -p "$PROJECT" -f "$COMPOSE_FILE" -f "$ORG_MOUNT_OVERRIDE")
RUN_ID=""
TORN_DOWN=0

dogfood_snapshot() { docker ps -a --filter 'name=kovo-dogfood' --format '{{.ID}} {{.State}}' | sort; }
DOGFOOD_BEFORE="$(dogfood_snapshot)"

stack_workers() {
  { docker ps -aq --filter "volume=$SCRATCH_VOLUME" 2>/dev/null
    [[ -n "$RUN_ID" ]] && docker ps -aq --filter "label=dev.kovo.run=$RUN_ID" 2>/dev/null
    [[ -n "$RUN_ID" ]] && docker ps -a --format '{{.ID}} {{.Label "dev.kovo.run"}}' 2>/dev/null | awk -v r="#${RUN_ID}:" 'index($2, r) { print $1 }'
  } | sort -u
}

teardown() {
  [[ "$TORN_DOWN" == 1 ]] && return 0
  TORN_DOWN=1
  if [[ "$KEEP" == 1 ]]; then say "--keep: leaving project '$PROJECT' up (tear down: ${COMPOSE[*]} down -v)"; return 0; fi
  "${COMPOSE[@]}" down -v --remove-orphans --timeout 10 >/dev/null 2>&1 || true
  # Sibling worker containers are created by kovo through docker-proxy (not compose-labelled): reap ONLY this stack's,
  # i.e. containers mounting this project's scratch volume (warm-pool runs are labelled `workspace-...#<runId>:...`).
  local ids
  ids="$(stack_workers)"
  [[ -n "$ids" ]] && docker rm -f $ids >/dev/null 2>&1 || true
  docker volume rm -f "$SCRATCH_VOLUME" >/dev/null 2>&1 || true
  rm -rf "$ORG_MOUNT_DIR"
}
trap teardown EXIT INT TERM

# ------------------------------------------------------------------------------------------------
# Images: reuse when the source fingerprint matches, else build (excluded from the E2E time budget).
# ------------------------------------------------------------------------------------------------
BUILD_START=$(date +%s)
fingerprint() {
  { git -C "$ROOT" rev-parse HEAD; git -C "$ROOT" diff HEAD -- . ':(exclude)scripts/org-in-a-box' ':(exclude)tests' ':(exclude)plans' ':(exclude)docs';
    git -C "$ROOT" ls-files --others --exclude-standard -- src scripts worker public drizzle ':(exclude)scripts/org-in-a-box'; } | sha256sum | cut -c1-24
}
FP="$(fingerprint)"
IMG_FP="$(docker image inspect -f '{{index .Config.Labels "org.kovo.orgsim.fingerprint"}}' "$KOVO_IMAGE" 2>/dev/null || true)"
if [[ "$FORCE_BUILD" == 1 || "$IMG_FP" != "$FP" ]]; then
  say "building production image $KOVO_IMAGE (fingerprint $FP; image had '${IMG_FP:-none}')..."
  docker build -q --label "org.kovo.orgsim.fingerprint=$FP" --build-arg "KOVO_WORKER_IMAGE=$WORKER_IMAGE" -t "$KOVO_IMAGE" "$ROOT" >/dev/null
else
  say "reusing production image $KOVO_IMAGE (fingerprint $FP)"
fi
WORKER_HASH="$(git -C "$ROOT" rev-parse HEAD:worker)"
IMG_WORKER_HASH="$(docker image inspect -f '{{index .Config.Labels "kovo.worker.source_hash"}}' "$WORKER_IMAGE" 2>/dev/null || true)"
if [[ "$IMG_WORKER_HASH" != "$WORKER_HASH" || -n "$(git -C "$ROOT" status --porcelain -- worker)" ]]; then
  say "building worker image $WORKER_IMAGE (worker tree $WORKER_HASH; image had '${IMG_WORKER_HASH:-none}')..."
  bash "$ROOT/scripts/worker-source-hash.sh" --tag "$WORKER_IMAGE" >/dev/null
else
  say "reusing worker image $WORKER_IMAGE (worker tree $WORKER_HASH)"
fi
BUILD_SEC=$(( $(date +%s) - BUILD_START ))

# ------------------------------------------------------------------------------------------------
# Boot + topology
# ------------------------------------------------------------------------------------------------
E2E_START=$(date +%s)
say "starting isolated compose project '$PROJECT'..."
"${COMPOSE[@]}" up -d --wait --wait-timeout 60 >/dev/null 2>"$OUT_DIR/compose-up.err" \
  || { "${COMPOSE[@]}" logs --tail 40 >&2 || true; die "compose up failed: $(tail -n 3 "$OUT_DIR/compose-up.err")"; }
KOVO_C="$("${COMPOSE[@]}" ps -q kovo)"
PROXY_C="$("${COMPOSE[@]}" ps -q docker-proxy)"
[[ -n "$KOVO_C" && -n "$PROXY_C" ]] || die "kovo/docker-proxy containers not found"
HOST_PORT="$("${COMPOSE[@]}" port kovo 8000 | sed 's/.*://')"
say "kovo up on ephemeral 127.0.0.1:${HOST_PORT} (project=$PROJECT)"

kovo_mounts="$(docker inspect -f '{{range .Mounts}}{{.Source}}->{{.Destination}};{{end}}' "$KOVO_C")"
kovo_env="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$KOVO_C")"
proxy_env="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$PROXY_C")"
kovo_hc="$(docker inspect -f '{{range .HostConfig.CapDrop}}{{.}} {{end}}|{{range .HostConfig.SecurityOpt}}{{.}} {{end}}|{{.HostConfig.Init}}' "$KOVO_C")"
exec_probe="$(docker exec "$KOVO_C" docker exec "$PROXY_C" true 2>&1 || true)"
TOPO_JSON="$(docker exec -i -w /app "$KOVO_C" node --input-type=module - <<'EOF'
import { readdirSync, existsSync } from 'node:fs'
const assets = existsSync('/app/build/client/assets') ? readdirSync('/app/build/client/assets') : []
const health = await fetch('http://127.0.0.1:8000/health').then(r => r.status).catch(() => 0)
const unauth = await fetch('http://127.0.0.1:8000/').then(r => r.status).catch(() => 0)
console.log(JSON.stringify({ uid: process.getuid(), nodeEnv: process.env.NODE_ENV ?? null, viteJs: assets.filter(a => a.endsWith('.js')).length, viteCss: assets.filter(a => a.endsWith('.css')).length, dockerSock: existsSync('/var/run/docker.sock'), health, unauth }))
EOF
)"
TOPO_FLAGS="$(node -e '
const [mounts, kenv, penv, hc, execProbe, topo] = process.argv.slice(1)
const t = JSON.parse(topo)
console.log(JSON.stringify({
  noDockerSockOnKovo: !/docker\.sock/.test(mounts) && t.dockerSock === false,
  dockerHostIsProxy: /^DOCKER_HOST=tcp:\/\/docker-proxy:2375$/m.test(kenv),
  proxyExecDisabled: /^EXEC=0$/m.test(penv),
  execDeniedThroughProxy: /403|forbidden/i.test(execProbe),
  capDropAll: /^ALL /.test(hc), seccompProfile: /seccomp=/.test(hc) && !/seccomp=unconfined/.test(hc), noNewPrivileges: /no-new-privileges/.test(hc), init: /\|true$/.test(hc),
  uid10001: t.uid === 10001, productionNodeEnv: t.nodeEnv === "production", viteBundle: t.viteJs > 0 && t.viteCss > 0,
  healthHttp: t.health, unauthHttp: t.unauth,
}))' "$kovo_mounts" "$kovo_env" "$proxy_env" "$kovo_hc" "$exec_probe" "$TOPO_JSON")"
printf '%s\n' "$TOPO_FLAGS" >"$OUT_DIR/topology.json"
say "topology: $TOPO_FLAGS"

# ------------------------------------------------------------------------------------------------
# Web-RPC scan
# ------------------------------------------------------------------------------------------------
driver() { # driver <step> [extra docker exec args...]
  local step="$1"; shift
  docker exec -i -w /app -e "ORG_SIM_STEP=$step" "$@" "$KOVO_C" node --input-type=module - <"$DIR/org-driver.mjs"
}
json_get() { node -e 'const o = JSON.parse(process.argv[1]); const v = process.argv[2].split(".").reduce((a, k) => a?.[k], o); console.log(Array.isArray(v) ? v.join(",") : (v ?? ""))' "$1" "$2"; }

SETUP="$(driver setup | tail -n 1)" || die "Web-RPC setup failed: $SETUP"
printf '%s\n' "$SETUP" >"$OUT_DIR/setup.json"
PROJECT_ID="$(json_get "$SETUP" projectId)"; PERSONA_IDS="$(json_get "$SETUP" personaIds)"
[[ "$PROJECT_ID" =~ ^[0-9a-f-]{36}$ ]] || die "setup returned no project id: $SETUP"
say "Web-RPC setup ok: project + model profile (live connection test) + 3P asset + 2 personas"

SEED_DIR="$OUT_DIR/repos"
node "$DIR/seed-acme-repos.mjs" --out "$SEED_DIR" >"$OUT_DIR/seed.json"
docker exec "$KOVO_C" mkdir -p "/data/repos/$PROJECT_ID"
tar -C "$SEED_DIR" -cf - . | docker exec -i "$KOVO_C" tar -xf - -C "/data/repos/$PROJECT_ID"
say "mounted 15 synthetic repos: $(cat "$OUT_DIR/seed.json")"

START_OUT="$(driver start -e "ORG_SIM_PROJECT_ID=$PROJECT_ID" -e "ORG_SIM_PERSONA_IDS=$PERSONA_IDS" | tail -n 1)" || die "Web-RPC start failed: $START_OUT"
printf '%s\n' "$START_OUT" >"$OUT_DIR/start.json"
RUN_ID="$(json_get "$START_OUT" runId)"
[[ "$RUN_ID" =~ ^[0-9a-f-]{36}$ ]] || die "start returned no run id: $START_OUT"
say "run $RUN_ID scoped: approved=$(json_get "$START_OUT" approved | tr ',' ' ' | wc -w) declined(3P)=$(json_get "$START_OUT" declined)"

WAIT_OUT="$(driver wait -e "ORG_SIM_RUN_ID=$RUN_ID" -e "ORG_SIM_WAIT_MS=$WAIT_MS" | tail -n 1)" || true
printf '%s\n' "$WAIT_OUT" >"$OUT_DIR/wait.json"
say "run terminal: $WAIT_OUT"

INSPECT="$(driver inspect -e "ORG_SIM_RUN_ID=$RUN_ID" | tail -n 1)" || die "inspect failed: $INSPECT"
printf '%s\n' "$INSPECT" >"$OUT_DIR/inspect.json"

# Real kovo-worker containers spawned through docker-proxy for THIS run (host Docker event log).
# Worker sibling containers are labelled with their assignment id (run label may be a workspace label), so
# attribute starts to THIS run by matching `dev.kovo.assignment` against the run's assignments.
# Epoch bounds padded on both sides: whole-second timestamps truncate sub-second event times, and a scan that
# finishes within the same second as its worker start returned zero events. A future --until just blocks briefly.
EVENTS_SINCE=$(( E2E_START - 2 ))
EVENTS_UNTIL=$(( $(date +%s) + 5 ))
docker events --since "$EVENTS_SINCE" --until "$EVENTS_UNTIL" --filter type=container --filter event=start \
  --filter "image=$WORKER_IMAGE" --format '{{index .Actor.Attributes "dev.kovo.assignment"}} {{index .Actor.Attributes "dev.kovo.run"}}' >"$OUT_DIR/worker-events.txt" 2>/dev/null || true
read -r WORKER_STARTS VERIFY_WORKER_STARTS < <(node -e '
const [file, inspect, runId] = process.argv.slice(1)
const ins = JSON.parse(inspect), ids = new Set((ins.workers ?? []).map(w => w.id))
const v9 = new Set((ins.workers ?? []).filter(w => /^Option 7 v9/.test(w.title)).map(w => w.id))
const rows = require("node:fs").readFileSync(file, "utf8").split("\n").filter(Boolean).map(l => l.split(" "))
// C17: pooled run_sandbox_script REPL siblings carry `<engine assignment>-repl-<slot>` (and a workspace run label).
const replOf = (set, a) => [...set].some(id => String(a).startsWith(`${id}-repl-`))
const ours = rows.filter(([a, r]) => ids.has(a) || replOf(ids, a) || r === runId || String(r).includes(`#${runId}:`))
const isEngineSandbox = a => v9.has(a) || replOf(v9, a)
console.log(ours.length, ours.filter(([a, r]) => isEngineSandbox(a) || (r === runId && String(a).startsWith("verify-pool-"))).length)' "$OUT_DIR/worker-events.txt" "$INSPECT" "$RUN_ID")
docker logs "$KOVO_C" >"$OUT_DIR/kovo.log" 2>&1 || true
LOG_SDK_UNAVAILABLE="$(grep -ci 'SDK files are unavailable' "$OUT_DIR/kovo.log" || true)"
LOG_PROXY_ERRORS="$(grep -Eci 'docker-proxy.*(error|refused|403)|403 Forbidden' "$OUT_DIR/kovo.log" || true)"
LLM_STATE="$(docker exec "$("${COMPOSE[@]}" ps -q acme-llm)" node -e 'fetch("http://127.0.0.1:18080/__llm/state").then(r => r.text()).then(t => console.log(t))' 2>/dev/null || echo '{}')"
ORG_STATE="$(docker exec "$("${COMPOSE[@]}" ps -q acme-org)" node -e 'fetch("http://127.0.0.1:8081/__org-sim/state").then(r => r.text()).then(t => console.log(t))' 2>/dev/null || echo '{}')"
# CC-ORG modern-SaaS twin fixture health (4 vulnerable twins + 4 negative controls), probed AFTER the org state snapshot.
TWIN_PROBE="$(docker exec "$("${COMPOSE[@]}" ps -q acme-org)" node /org/acme-org-server.mjs --role twin-probe --port 8080 2>/dev/null || true)"
[[ -n "$TWIN_PROBE" ]] || TWIN_PROBE='{}'
printf '%s\n' "$TWIN_PROBE" >"$OUT_DIR/twin-probe.json"
printf '%s\n' "$LLM_STATE" >"$OUT_DIR/llm-state.json"; printf '%s\n' "$ORG_STATE" >"$OUT_DIR/org-state.json"

# ------------------------------------------------------------------------------------------------
# UI Atlas (non-UTC Playwright, production bundle)
# ------------------------------------------------------------------------------------------------
UI_OUT='{"ok":true,"skipped":true,"totals":{}}'
if [[ "$SKIP_UI" != 1 ]]; then
  UI_META="$(driver ui-meta -e "ORG_SIM_RUN_ID=$RUN_ID" | tail -n 1)"
  UI_OUT="$(docker run --rm -i --network "container:$KOVO_C" -v "${PROJECT}_kovo_data:/data:ro" -w /app \
    --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges:true --shm-size 512m --init \
    --label "org.kovo.orgsim.project=$PROJECT" -e "ORG_SIM_UI_META=$UI_META" \
    "$KOVO_IMAGE" node --input-type=module - <"$DIR/ui-atlas.mjs" 2>"$OUT_DIR/ui-atlas.err" | tail -n 1)" || true
  [[ -n "$UI_OUT" ]] || UI_OUT="{\"ok\":false,\"error\":\"ui atlas produced no output: $(tail -n 1 "$OUT_DIR/ui-atlas.err" | tr -d '"\\' | cut -c1-160)\"}"
fi
printf '%s\n' "$UI_OUT" >"$OUT_DIR/ui-atlas.json"
E2E_SEC=$(( $(date +%s) - E2E_START ))

# ------------------------------------------------------------------------------------------------
# Teardown + leftover proof (before scoring so leaks fail the run)
# ------------------------------------------------------------------------------------------------
teardown
TEARDOWN_SEC=$(( $(date +%s) - E2E_START - E2E_SEC ))
LEFT_CONTAINERS="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')"
LEFT_WORKERS="$(stack_workers | grep -c . || true)"
LEFT_VOLUMES="$(docker volume ls -q | grep -c -- "^${PROJECT}_" || true)"
LEFT_NETWORKS="$(docker network ls --format '{{.Name}}' | grep -c -- "^${PROJECT}_" || true)"
DOGFOOD_AFTER="$(dogfood_snapshot)"
[[ "$KEEP" == 1 ]] && { LEFT_CONTAINERS=0; LEFT_VOLUMES=0; LEFT_NETWORKS=0; LEFT_WORKERS=0; }

# ------------------------------------------------------------------------------------------------
# Scorecard
# ------------------------------------------------------------------------------------------------
SCORE="$(node -e '
const A = process.argv.slice(1)
const [topo, inspect, ui, llm, org, waitOut] = A.slice(0, 6).map(x => { try { return JSON.parse(x) } catch { return {} } })
const [workerStarts, verifyWorkerStarts, logSdk, logProxy, e2eSec, budgetSec, leftC, leftW, leftV, leftN, buildSec, teardownSec] = A.slice(6, 18).map(Number)
const dogfoodUnchanged = A[18] === A[19]
const ut = ui.totals ?? {}
const cov = inspect.coverage ?? {}
const reachedOrigins = new Set([...(cov.endpointOrigins ?? []), ...(cov.exchangeOrigins ?? []).map(e => e.origin)].map(o => String(o).replace(/\/$/, "")))
const approved = (A[20] ?? "").split(",").filter(Boolean)
const minConfirmed = Math.max(1, Number(A[21] ?? 1) || 1)
const twins = (() => { try { return JSON.parse(A[22] ?? "{}") } catch { return {} } })()
const { whiteBoxCoverageCheck } = require(A[23])
const reachedOrQuarantined = approved.filter(o => reachedOrigins.has(o) || (cov.quarantined ?? []).some(q => q.startsWith(o)))
const seeded = inspect.seededConfirmed ?? {}
const checks = [
  ["kovo boots from the Vite-bundled production image (UID 10001, NODE_ENV=production)", topo.viteBundle && topo.uid10001 && topo.productionNodeEnv && topo.healthHttp === 200 && topo.unauthHttp === 401, `vite=${topo.viteBundle} uid=${topo.uid10001} env=${topo.productionNodeEnv} health=${topo.healthHttp} unauth=${topo.unauthHttp}`],
  ["docker-proxy EXEC=0, NO docker.sock on kovo, DOCKER_HOST=docker-proxy, exec denied", topo.noDockerSockOnKovo && topo.dockerHostIsProxy && topo.proxyExecDisabled && topo.execDeniedThroughProxy, `sock=${!topo.noDockerSockOnKovo} host=${topo.dockerHostIsProxy} EXEC0=${topo.proxyExecDisabled} denied=${topo.execDeniedThroughProxy}`],
  ["kovo hardening: cap_drop ALL + seccomp profile + no-new-privileges + init", topo.capDropAll && topo.seccompProfile && topo.noNewPrivileges && topo.init, `capDrop=${topo.capDropAll} seccomp=${topo.seccompProfile} nnp=${topo.noNewPrivileges} init=${topo.init}`],
  ["run reaches terminal complete", inspect.status === "complete", `status=${inspect.status} phase=${inspect.phase} wait=${waitOut.ms ?? "?"}ms`],
  ["phase0CompletedAt != null", inspect.phase0Completed === true, `phase0Completed=${inspect.phase0Completed}`],
  ["phase0.code_slices > 0 (bundled parser-worker)", (inspect.codeSlices ?? 0) > 0, `codeSlices=${inspect.codeSlices}`],
  ["seedInvariants failures == 0", inspect.seedInvariantFailures === 0, `seedInvariantFailures=${inspect.seedInvariantFailures}`],
  ["real kovo-worker containers spawned through docker-proxy (incl. swarm sandbox REPL)", workerStarts >= 1 && verifyWorkerStarts >= 1, `workerStarts=${workerStarts} engineSandboxStarts=${verifyWorkerStarts}`],
  ["0 \"SDK files are unavailable\" + 0 docker-proxy errors", (inspect.sdkUnavailable ?? 1) === 0 && logSdk === 0 && (inspect.dockerProxyErrors ?? 1) === 0 && logProxy === 0, `events sdk=${inspect.sdkUnavailable} proxy=${inspect.dockerProxyErrors}; logs sdk=${logSdk} proxy=${logProxy}`],
  [`verify_finding confirms >= ${minConfirmed} seeded finding(s) (kernel receipt)`, (seeded.idor ?? 0) >= 1 && (seeded.idor ?? 0) + (seeded.unauthExport ?? 0) >= minConfirmed, `idor=${seeded.idor} unauthExport=${seeded.unauthExport} verifyCalls=${inspect.verifyCalls} confirmed=${inspect.verifyConfirmed}`],
  ["C4-A regression guard: verify_finding never rejects a terminal for persona originAllowlist", !(inspect.verifyReasons ?? []).some(r => /not in persona "[^"]+" originAllowlist/.test(r)), `originAllowlistRejections=${(inspect.verifyReasons ?? []).filter(r => /originAllowlist/.test(r)).length}`],
  ["tarpit origin quarantined without stalling the run", (cov.quarantined ?? []).some(q => q.includes("tarpit.acme.test")), `quarantined=${JSON.stringify(cov.quarantined ?? [])}`],
  ["3P auth-vendor never auto-selected or probed", !approved.some(o => o.includes("auth-vendor")) && !(org.hits?.authVendor?.total > 0), `approved3P=${approved.some(o => o.includes("auth-vendor"))} hits=${org.hits?.authVendor?.total ?? 0}`],
  ["flaky origin recovers after one failure (not quarantined)", (org.flakyFailures ?? 0) >= 1 && (org.hits?.flakyAuth?.total ?? 0) > (org.flakyFailures ?? 0) && !(cov.quarantined ?? []).some(q => q.includes("flaky-auth")), `failures=${org.flakyFailures} hits=${org.hits?.flakyAuth?.total ?? 0}`],
  ["zero confirmed false positives on clean origins", (inspect.falsePositives ?? [1]).length === 0, `falsePositives=${JSON.stringify(inspect.falsePositives ?? null)}`],
  ["turnsUsed > 0 => durableTranscriptTurns > 0 (on disk)", (inspect.turnsUsed ?? 0) > 0 && (inspect.durableTranscriptTurns ?? 0) > 0 && inspect.transcriptsMissing === 0, `turnsUsed=${inspect.turnsUsed} durable=${inspect.durableTranscriptTurns} missing=${inspect.transcriptsMissing}`],
  ["0 \"no durable transcript was recorded\" (events + Workflow UI)", inspect.noTranscriptEvents === 0 && (ut.noTranscript ?? 0) === 0, `events=${inspect.noTranscriptEvents} ui=${ut.noTranscript ?? "skipped"}`],
  ["working_board_member_idle == 0", inspect.boardIdle === 0, `boardIdle=${inspect.boardIdle}`],
  ["persona.refresh_failed == 0", inspect.personaRefreshFailed === 0, `personaRefreshFailed=${inspect.personaRefreshFailed}`],
  ["multi-origin coverage: every approved origin reached or quarantined", approved.length > 0 && reachedOrQuarantined.length === approved.length, `${reachedOrQuarantined.length}/${approved.length} reached-or-quarantined; quarantined=${(cov.quarantined ?? []).length}`],
  whiteBoxCoverageCheck(inspect, llm),
  ["mock LLM drove http_send + read_source + run_sandbox_script + verify_finding", (llm.toolCalls?.http_send ?? 0) >= 1 && (llm.toolCalls?.read_source ?? 0) >= 1 && (llm.toolCalls?.run_sandbox_script ?? 0) >= 1 && (llm.toolCalls?.verify_finding ?? 0) >= 1 && (llm.authMissing ?? 1) === 0, `tools=${JSON.stringify(llm.toolCalls ?? {})} requests=${llm.requests} verify=${JSON.stringify(llm.verifyOutcomes ?? [])}`],
  ["modern-SaaS twins healthy: 4 vulnerable twins + 4 negative controls (fixture probe)", twins.ok === true && (twins.checks ?? []).length === 8, `${(twins.checks ?? []).filter(c => c.pass).length}/8 ${(twins.checks ?? []).filter(c => !c.pass).map(c => `${c.twin}:${c.side}(${c.detail})`).join(" ")}`.trim()],
  ["UI atlas (LA tz; 1280 light/dark + 390 mobile): overflowX/clipped/console/page/404 == 0", ui.skipped === true || (ui.ok === true && ut.pages > 0), ui.skipped ? "skipped (--skip-ui)" : `pages=${ut.pages} overflowX=${ut.overflowX} clipped=${ut.clipped} zeroWidth=${ut.zeroWidth} console=${ut.consoleErrors} page=${ut.pageErrors} 404=${ut.http404s} 5xx=${ut.http5xx} failed=${ut.requestFailed} theme=${ut.themeMismatch}${ui.error ? " error=" + ui.error : ""}`],
  ["isolated teardown: 0 leftover containers/workers/volumes/networks", leftC === 0 && leftW === 0 && leftV === 0 && leftN === 0, `containers=${leftC} workers=${leftW} volumes=${leftV} networks=${leftN} (teardown ${teardownSec}s)`],
  ["kovo-dogfood untouched", dogfoodUnchanged, dogfoodUnchanged ? "container ids/states identical" : "CHANGED"],
  [`E2E wall time <= ${budgetSec}s (excl. image build)`, e2eSec <= budgetSec, `e2e=${e2eSec}s build=${buildSec}s`],
]
const ok = checks.every(c => c[1] === true)
// Known product gaps the twin reproduces on purpose (reported, not failed, until the fix lands; then raise ORG_SIM_MIN_CONFIRMED).
const knownGaps = (inspect.verifyReasons ?? []).some(r => /credential-less public root requires a downstream authenticated/.test(r))
  ? ["kernel public-root rule: a single-hop anonymous terminal (upload.acme.test internal export, missing-auth class) cannot confirm while attackerPersonas are set"] : []
for (const g of knownGaps) console.error(`  GAP   ${g}`)
for (const [name, pass, detail] of checks) console.error(`  ${pass === true ? "PASS" : "FAIL"}  ${name} — ${detail}`)
console.log(JSON.stringify({ ok, runId: inspect.runId, e2eSec, buildSec, knownGaps, checks: checks.map(([name, pass, detail]) => ({ name, pass: pass === true, detail })) }))
' "$TOPO_FLAGS" "$INSPECT" "$UI_OUT" "$LLM_STATE" "$ORG_STATE" "$WAIT_OUT" \
  "$WORKER_STARTS" "$VERIFY_WORKER_STARTS" "$LOG_SDK_UNAVAILABLE" "$LOG_PROXY_ERRORS" "$E2E_SEC" "$BUDGET_SEC" \
  "$LEFT_CONTAINERS" "$LEFT_WORKERS" "$LEFT_VOLUMES" "$LEFT_NETWORKS" "$BUILD_SEC" "$TEARDOWN_SEC" \
  "$DOGFOOD_BEFORE" "$DOGFOOD_AFTER" "$(json_get "$START_OUT" approved)" "${ORG_SIM_MIN_CONFIRMED:-1}" "$TWIN_PROBE" \
  "$DIR/whitebox-scorecard.mjs")"
printf '%s\n' "$SCORE" >"$OUT_DIR/scorecard.json"
say "scorecard: $OUT_DIR/scorecard.json"
if node -e 'process.exit(JSON.parse(process.argv[1]).ok ? 0 : 1)' "$SCORE"; then
  say "PASS (project=$PROJECT run=$RUN_ID e2e=${E2E_SEC}s)"
  exit 0
fi
say "FAIL (project=$PROJECT run=$RUN_ID; artifacts in $OUT_DIR)"
exit 1
