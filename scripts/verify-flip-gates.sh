#!/usr/bin/env bash
# verify-flip-gates.sh — one-shot runner for the AGENTS.md "Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)".
#
# No engine/planner/pipeline stage may flip ON by default (e.g. KOVO_V10_LEAD_MARKET, KOVO_V10_MATRIX_SWEEP,
# KOVO_V9_BROWSER_DISCOVERY) until BOTH layers pass on the merged tree. This runner drives the existing harnesses
# (it adds no new scan path) and folds their results into one structured JSON verdict:
#
#   --layer1  Hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E
#             1. `npm run build` (the Workflow UI leg boots the production server bundle; --skip-build reuses it)
#             2. hermetic unit suites: tests/v9-phase0-and-multi-origin.test.ts, tests/v9-durable-transcript.test.ts
#             3. tests/ui/e2e-v9-realistic-blackbox.test.ts (4 loopback origins incl. a tarpit, $0 mock model,
#                real Execution -> SQLite -> serve.ts -> Chromium Workflow UI)
#             => { layer1: { passed, durableTranscriptOk, phase0CompletedOk, multiOriginOk, tarpitQuarantineOk, ... } }
#             A missing Chromium (the E2E silently skips its UI leg) fails durableTranscriptOk closed.
#
#   --layer2  Real docker-compose + docker-proxy (EXEC: "0") Web-RPC smoke
#             1. static README topology check of docker-compose.yml (EXEC "0" on docker-proxy, no docker.sock on
#                kovo, DOCKER_HOST=tcp://docker-proxy:2375, internal socket bridge) and docker-proxy env parity
#                between the README file and the org-sim twin's compose file;
#             2. scripts/org-in-a-box/run-org-in-a-box.sh: boots that topology with the production image + real
#                kovo-worker siblings and drives a full scan over Web-RPC (/_serverFn/<id>), asserting on disk;
#             => { layer2: { passed, dockerProxyExecZero, noDockerSockOnKovo, webRpcOk, ... } }
#
#   --with-v10-flags  Export KOVO_V10_LEAD_MARKET=1 KOVO_V10_MATRIX_SWEEP=1 KOVO_V9_BROWSER_DISCOVERY=1 into every
#             leg. Without it the flags are explicitly UNSET (`env -u`) so the baseline measures the default path
#             even if the caller's shell exports them. Layer 2 additionally fails closed unless the org-sim compose
#             file forwards every flag into the `kovo` container (`KOVO_X: ${KOVO_X:-}`), because compose only
#             passes host env through interpolation.
#
#   Kernel post-review backstop (every mode): `node scripts/check-kernel-review.ts --fail-on-pending --json` runs
#             against this checkout; ANY open `Post-review: pending <review-id>` (no `Closes-post-review:` + concrete
#             `Reviewed-by:` + rejecting FP corpus pin yet) fails the verdict closed, as does a missing/erroring checker.
#             => { kernelPostReview: { checked, passed, openCount, open: [{ reviewId, commit, ageHours }], ... } }
#
#   --rescore <dir>  Re-score a previous run's artifact dir (its saved exit codes, TAP, and org-sim scorecard)
#             without running anything — e.g. after a parser fix, or to re-check one layer.
#
#   --dry-run Print the exact plan (argv-exact commands, env, invariants) plus the hermetic static topology
#             check as the same JSON schema with measured fields = null, and exit 0. Runs no suites, no Docker.
#
# Usage:
#   bash scripts/verify-flip-gates.sh [--layer1] [--layer2] [--with-v10-flags] [--dry-run]
#        [--skip-build] [--skip-org-ui] [--artifacts <dir> | --rescore <dir>] [--out <file.json>]
#   (no layer flag = both layers; Layer 2 needs Docker: newgrp docker -c 'bash scripts/verify-flip-gates.sh --layer2')
#
# Output: ONE JSON line on stdout (also written to <artifacts>/flip-gates.json and --out). Progress goes to stderr.
# Only structured counters/booleans are emitted — never raw HTTP bodies, probe strings, or keys. Inspect the raw
# TAP/org-sim artifacts with `node -e`, not by pasting them into a model.
#
# Exit: 0 every selected layer passed + 0 open kernel post-reviews (or --dry-run), 1 a gate failed, 2 bad arguments, 3 missing prerequisites.
set -euo pipefail
umask 077

readonly SCRIPT_NAME="verify-flip-gates"
readonly SCHEMA="kovo.flip-gates.v1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
# Flags gated by this runner. The external OSS dogfood VM harness (foundry) mirrors this list in its
# OSS_FEATURE_FLAG_ALLOWLIST; update both when a flag is added or retired.
readonly V10_FLAGS=(KOVO_V10_LEAD_MARKET KOVO_V10_MATRIX_SWEEP KOVO_V9_BROWSER_DISCOVERY)
readonly L1_UNIT_SUITES=(tests/v9-phase0-and-multi-origin.test.ts tests/v9-durable-transcript.test.ts)
readonly L1_E2E_SUITE="tests/ui/e2e-v9-realistic-blackbox.test.ts"
readonly L1_E2E_TIMEOUT_MS=150000
readonly README_COMPOSE="docker-compose.yml"
readonly ORG_SIM_RUNNER="scripts/org-in-a-box/run-org-in-a-box.sh"
readonly ORG_SIM_COMPOSE="scripts/org-in-a-box/compose.org-in-a-box.yml"

RUN_L1=0
RUN_L2=0
WITH_V10=0
DRY_RUN=0
RESCORE=0
SKIP_BUILD=0
SKIP_ORG_UI=0
ART_DIR=""
OUT_FILE=""

log() { printf '[%s] %s\n' "$SCRIPT_NAME" "$*" >&2; }
usage_error() { log "ERROR: $*"; log "Run with --help for usage."; exit 2; }
usage() { sed -n '2,50p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --layer1) RUN_L1=1; shift ;;
    --layer2) RUN_L2=1; shift ;;
    --with-v10-flags) WITH_V10=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-org-ui) SKIP_ORG_UI=1; shift ;;
    --artifacts) [[ $# -ge 2 && -n "$2" ]] || usage_error "--artifacts needs a directory"; ART_DIR="$2"; shift 2 ;;
    --rescore) [[ $# -ge 2 && -n "$2" ]] || usage_error "--rescore needs an artifact directory"; RESCORE=1; ART_DIR="$2"; shift 2 ;;
    --out) [[ $# -ge 2 && -n "$2" ]] || usage_error "--out needs a file path"; OUT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage_error "unknown argument: $1" ;;
  esac
done
if [[ "$RUN_L1" == 0 && "$RUN_L2" == 0 ]]; then RUN_L1=1; RUN_L2=1; fi
[[ "$DRY_RUN" == 1 && "$RESCORE" == 1 ]] && usage_error "--dry-run and --rescore are mutually exclusive"

command -v node >/dev/null 2>&1 || { log "missing prerequisite: node"; exit 3; }
cd "$ROOT"

if [[ -z "$ART_DIR" ]]; then
  if [[ "$DRY_RUN" == 1 ]]; then ART_DIR="@ARTIFACTS@"; else ART_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-flip-gates.XXXXXX")"; fi
fi
[[ "$DRY_RUN" == 1 || "$RESCORE" == 1 ]] || mkdir -p "$ART_DIR/layer1" "$ART_DIR/layer2"

L1_RCS=""
L2_RC=""
L2_PREREQ=""
if [[ "$RESCORE" == 1 ]]; then
  [[ -f "$ART_DIR/exit-codes" ]] || usage_error "--rescore: $ART_DIR/exit-codes not found (not a verify-flip-gates artifact dir)"
  while IFS='=' read -r key value; do
    [[ "$value" =~ ^[a-z0-9_=\ ]*$ ]] || usage_error "--rescore: malformed $key in $ART_DIR/exit-codes"
    case "$key" in
      L1_RCS) L1_RCS="$value" ;;
      L2_RC) L2_RC="$value" ;;
      L2_PREREQ) L2_PREREQ="$value" ;;
      # The flag state the artifacts were produced under wins over the rescore command line.
      WITH_V10) WITH_V10="$([[ "$value" == 1 ]] && echo 1 || echo 0)" ;;
    esac
  done <"$ART_DIR/exit-codes"
  log "rescore: re-scoring $ART_DIR (no suites or Docker are run)"
fi

# ------------------------------------------------------------------------------------------------
# Flag env: `env K=1 ...` when flipped, `env -u K ...` for the default-path baseline.
# ------------------------------------------------------------------------------------------------
FLAG_ENV=(env)
for flag in "${V10_FLAGS[@]}"; do
  if [[ "$WITH_V10" == 1 ]]; then FLAG_ENV+=("$flag=1"); else FLAG_ENV+=(-u "$flag"); fi
done
# Which flags any src/server module actually reads (a flag no module reads makes the flip a no-op).
FLAG_WIRING=""
for flag in "${V10_FLAGS[@]}"; do
  if grep -rqF -- "$flag" src/server 2>/dev/null; then FLAG_WIRING+="$flag=1 "; else FLAG_WIRING+="$flag=0 "; fi
done

# ------------------------------------------------------------------------------------------------
# Exact commands (the dry-run plan renders these same arrays; real mode executes them).
# ------------------------------------------------------------------------------------------------
render() { local s; s="$(printf '%q ' "$@")"; printf '%s' "${s% }"; }
L1_BUILD_CMD=(npm run build)
L1_UNIT_CMDS=()
for i in "${!L1_UNIT_SUITES[@]}"; do
  L1_UNIT_CMDS+=("$(render "${FLAG_ENV[@]}" node --test --test-reporter=tap "${L1_UNIT_SUITES[$i]}")")
done
L1_E2E_CMD=("${FLAG_ENV[@]}" "KOVO_L1_SHOT=$ART_DIR/layer1/workflow-durable-transcript-1280.png"
  node --test --test-reporter=tap "--test-timeout=$L1_E2E_TIMEOUT_MS" "$L1_E2E_SUITE")
L2_ORG_CMD=("${FLAG_ENV[@]}" "ORG_SIM_OUT_DIR=$ART_DIR/layer2" bash "$ORG_SIM_RUNNER")
[[ "$SKIP_ORG_UI" == 1 ]] && L2_ORG_CMD+=(--skip-ui)

PLAN_L1=""
if [[ "$RUN_L1" == 1 ]]; then
  [[ "$SKIP_BUILD" == 1 ]] || PLAN_L1+="$(render "${L1_BUILD_CMD[@]}")"$'\n'
  for c in "${L1_UNIT_CMDS[@]}"; do PLAN_L1+="$c"$'\n'; done
  PLAN_L1+="$(render "${L1_E2E_CMD[@]}")"$'\n'
fi
PLAN_L2=""
if [[ "$RUN_L2" == 1 ]]; then
  PLAN_L2+="static: README $README_COMPOSE topology + docker-proxy env parity with $ORG_SIM_COMPOSE"$'\n'
  PLAN_L2+="$(render "${L2_ORG_CMD[@]}")"$'\n'
fi

# ------------------------------------------------------------------------------------------------
# Execution
# ------------------------------------------------------------------------------------------------
EXECUTE=1
[[ "$DRY_RUN" == 1 || "$RESCORE" == 1 ]] && EXECUTE=0
if [[ "$EXECUTE" == 1 && "$RUN_L1" == 1 ]]; then
  if [[ "$SKIP_BUILD" == 0 ]]; then
    log "layer1: building the production bundle (npm run build)..."
    rc=0; "${L1_BUILD_CMD[@]}" >"$ART_DIR/layer1/build.log" 2>&1 || rc=$?
    L1_RCS+="build=$rc "
  fi
  if [[ ! -f build/server/server.js ]]; then
    log "layer1: build/server/server.js missing — the Workflow UI leg cannot boot (drop --skip-build)"
  fi
  log "layer1: hermetic unit suites (${L1_UNIT_SUITES[*]})..."
  pids=()
  for i in "${!L1_UNIT_SUITES[@]}"; do
    "${FLAG_ENV[@]}" node --test --test-reporter=tap "${L1_UNIT_SUITES[$i]}" >"$ART_DIR/layer1/unit$i.tap" 2>&1 &
    pids+=("$!")
  done
  for i in "${!pids[@]}"; do rc=0; wait "${pids[$i]}" || rc=$?; L1_RCS+="unit$i=$rc "; done
  # The E2E runs alone: it asserts wall-clock bounds (v9 leg < 6s, run < 35s) that parallel load would flake.
  log "layer1: hostile multi-origin black-box + Workflow UI durable transcript E2E ($L1_E2E_SUITE)..."
  rc=0; "${L1_E2E_CMD[@]}" >"$ART_DIR/layer1/e2e.tap" 2>&1 || rc=$?
  L1_RCS+="e2e=$rc"
fi

if [[ "$EXECUTE" == 1 && "$RUN_L2" == 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    L2_PREREQ="docker_cli_missing"
  elif ! docker info >/dev/null 2>&1; then
    L2_PREREQ="docker_daemon_unreachable"
  elif ! docker compose version >/dev/null 2>&1; then
    L2_PREREQ="docker_compose_missing"
  fi
  if [[ -n "$L2_PREREQ" ]]; then
    log "layer2: missing prerequisite ($L2_PREREQ); run under: newgrp docker -c 'bash scripts/verify-flip-gates.sh --layer2'"
  else
    log "layer2: README docker-compose + docker-proxy (EXEC=0) Web-RPC smoke via $ORG_SIM_RUNNER..."
    rc=0; "${L2_ORG_CMD[@]}" >"$ART_DIR/layer2/org-sim.stdout" 2>"$ART_DIR/layer2/org-sim.stderr" || rc=$?
    L2_RC="$rc"
  fi
fi

[[ "$EXECUTE" == 1 ]] && printf 'L1_RCS=%s\nL2_RC=%s\nL2_PREREQ=%s\nWITH_V10=%s\n' "$L1_RCS" "$L2_RC" "$L2_PREREQ" "$WITH_V10" >"$ART_DIR/exit-codes"

# ------------------------------------------------------------------------------------------------
# Kernel post-review backstop: no default-ON flip while any optimistic kernel merge is unreviewed.
# Always evaluated against the current checkout (also under --dry-run / --rescore); fail-closed.
# ------------------------------------------------------------------------------------------------
KR_JSON=""
KR_RC=""
if [[ -f "$ROOT/scripts/check-kernel-review.ts" ]]; then
  log "kernel post-review backstop: check-kernel-review.ts --fail-on-pending..."
  KR_RC=0
  KR_JSON="$(node "$ROOT/scripts/check-kernel-review.ts" --fail-on-pending --json --root "$ROOT" 2>/dev/null)" || KR_RC=$?
else
  log "kernel post-review backstop: scripts/check-kernel-review.ts missing (fails closed)"
fi

# ------------------------------------------------------------------------------------------------
# Structured verdict
# ------------------------------------------------------------------------------------------------
summary_js() {
  cat <<'EOF'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const E = process.env
const root = E.FG_ROOT, art = E.FG_ART
const dry = E.FG_DRY_RUN === '1', withV10 = E.FG_WITH_V10 === '1'
const runL1 = E.FG_RUN_L1 === '1', runL2 = E.FG_RUN_L2 === '1'
const flags = E.FG_FLAGS.split(' ').filter(Boolean)
const lines = s => (s ?? '').split('\n').filter(Boolean)
const kv = s => Object.fromEntries((s ?? '').split(' ').filter(Boolean).map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]))
const readText = p => { try { return readFileSync(p, 'utf8') } catch { return null } }
const readJson = p => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch { return null } }
const short = s => String(s ?? '').split('\n').map(x => x.trim()).find(Boolean)?.slice(0, 160) ?? null

// ---- minimal block-YAML reader for compose files (maps, scalar sequences, comments, quoted scalars) ----
function parseYaml(text) {
  const toks = []
  for (const raw of text.split('\n')) {
    let out = '', q = null
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i]
      if (q) { if (c === q) q = null; out += c; continue }
      if (c === '"' || c === "'") { q = c; out += c; continue }
      if (c === '#' && (i === 0 || /\s/.test(raw[i - 1]))) break
      out += c
    }
    if (!out.trim()) continue
    toks.push({ indent: out.length - out.trimStart().length, text: out.trim() })
  }
  const scalar = v => { const t = v.trim(); return /^(["']).*\1$/.test(t) ? t.slice(1, -1) : t }
  function block(i, indent) {
    if (i >= toks.length) return [null, i]
    if (toks[i].text === '-' || toks[i].text.startsWith('- ')) {
      const arr = []
      while (i < toks.length && toks[i].indent === indent && (toks[i].text === '-' || toks[i].text.startsWith('- '))) { arr.push(scalar(toks[i].text.slice(1))); i++ }
      return [arr, i]
    }
    const obj = {}
    while (i < toks.length && toks[i].indent === indent) {
      const t = toks[i].text, m = /^("[^"]*"|'[^']*'|[^:]+?):(?:\s+(.*))?$/.exec(t)
      if (!m) throw new Error(`unparseable compose line: ${t.slice(0, 60)}`)
      const key = scalar(m[1]); i++
      if (m[2] !== undefined && m[2] !== '') { obj[key] = scalar(m[2]); continue }
      const next = toks[i]
      if (next && (next.indent > indent || (next.indent === indent && (next.text === '-' || next.text.startsWith('- '))))) {
        const [v, j] = block(i, next.indent); obj[key] = v; i = j
      } else obj[key] = null
    }
    return [obj, i]
  }
  return block(0, toks[0]?.indent ?? 0)[0] ?? {}
}
const envMap = env => Array.isArray(env)
  ? Object.fromEntries(env.map(e => { const k = e.indexOf('='); return k < 0 ? [e, ''] : [e.slice(0, k), e.slice(k + 1)] }))
  : { ...(env ?? {}) }
function topology(rel) {
  const text = readText(join(root, rel))
  if (text == null) return { file: rel, error: 'missing' }
  try {
    const doc = parseYaml(text), svc = doc.services ?? {}
    const sockMounts = Object.entries(svc).filter(([, s]) => (s?.volumes ?? []).some(v => /docker\.sock/.test(String(v)))).map(([n]) => n)
    return {
      file: rel, proxyEnv: envMap(svc['docker-proxy']?.environment), kovoEnv: envMap(svc.kovo?.environment),
      kovoVolumes: (svc.kovo?.volumes ?? []).map(String), sockMounts,
      socketNetInternal: String(doc.networks?.docker_socket_net?.internal) === 'true',
      kovoOnSocketNet: (Array.isArray(svc.kovo?.networks) ? svc.kovo.networks : Object.keys(svc.kovo?.networks ?? {})).includes('docker_socket_net'),
    }
  } catch (err) { return { file: rel, error: short(err?.message) } }
}
const sortedJson = o => JSON.stringify(Object.keys(o ?? {}).sort().map(k => [k, o[k]]))
const readme = topology(E.FG_README_COMPOSE), orgSim = topology(E.FG_ORG_SIM_COMPOSE)
const topoChecks = t => t.error ? { ok: false, error: t.error } : {
  execZero: t.proxyEnv.EXEC === '0',
  noDockerSockOnKovo: !t.kovoVolumes.some(v => /docker\.sock/.test(v)),
  dockerSockOnlyOnProxy: t.sockMounts.length === 1 && t.sockMounts[0] === 'docker-proxy',
  dockerHostIsProxy: t.kovoEnv.DOCKER_HOST === 'tcp://docker-proxy:2375',
  socketNetInternal: t.socketNetInternal,
  kovoOnSocketNet: t.kovoOnSocketNet,
}
const allTrue = o => !!o && !o.error && Object.values(o).every(v => v === true)
function kernelPostReview() {
  if (E.FG_KR_RC === '') return { checked: false, passed: false, openCount: null, open: [], error: 'checker_missing' }
  let scan = null
  try { scan = JSON.parse(E.FG_KR_JSON ?? '') } catch { scan = null }
  if (!scan || !Array.isArray(scan.open)) return { checked: false, passed: false, openCount: null, open: [], error: `checker_exit_${E.FG_KR_RC}` }
  const open = scan.open.map(e => ({ reviewId: String(e.reviewId), commit: String(e.commit).slice(0, 12), ageHours: Number(e.ageHours) }))
  const errors = Array.isArray(scan.violations) ? scan.violations.map(short) : []
  return {
    checked: true, passed: E.FG_KR_RC === '0' && scan.ok === true && open.length === 0 && errors.length === 0,
    openCount: open.length, open, closedCount: Array.isArray(scan.closed) ? scan.closed.length : null, window: short(scan.window), error: errors[0] ?? null,
  }
}
const readmeChecks = topoChecks(readme), orgSimChecks = topoChecks(orgSim)
const forwarded = orgSim.error ? [] : flags.filter(f => new RegExp(`^\\$\\{${f}(?::?-[^}]*)?\\}$`).test(String(orgSim.kovoEnv[f] ?? '')))
const staticTopology = {
  readme: { file: readme.file, ...readmeChecks, ok: allTrue(readmeChecks) },
  orgSim: { file: orgSim.file, ...orgSimChecks, ok: allTrue(orgSimChecks) },
  proxyEnvParity: !readme.error && !orgSim.error && sortedJson(readme.proxyEnv) === sortedJson(orgSim.proxyEnv),
  orgSimForwardsV10Flags: flags.every(f => forwarded.includes(f)),
  orgSimMissingFlagForwards: flags.filter(f => !forwarded.includes(f)),
}

const nullL1 = { passed: null, durableTranscriptOk: null, phase0CompletedOk: null, multiOriginOk: null, tarpitQuarantineOk: null, brokerDenialOk: null, uiLegRan: null }
const nullL2 = { passed: null, dockerProxyExecZero: null, noDockerSockOnKovo: null, workerSpawnViaProxyOk: null, webRpcOk: null, phase0CompletedOk: null, durableTranscriptOk: null, multiOriginOk: null, tarpitQuarantineOk: null, v10FlagsForwarded: null }

// ---- Layer 1: TAP parsing + ordered invariant attribution ----
function tap(p) {
  const t = readText(p)
  if (t == null) return { ran: false, pass: 0, fail: 0, diags: [], errors: [] }
  const num = k => Number((new RegExp(`^# ${k} (\\d+)$`, 'm').exec(t) ?? [])[1] ?? 0)
  const errors = [...t.matchAll(/^\s*error: (?:\|-?\n\s*)?['"]?(.+?)['"]?$/gm)].map(m => short(m[1]))
  const diags = [...t.matchAll(/^\s*# (.+)$/gm)].map(m => m[1])
  // First stack frame inside the suite file itself (the `location:` line is the test declaration, not a frame).
  const frame = /^\s*stack: [\s\S]*?e2e-v9-realistic-blackbox\.test\.ts:(\d+):\d+/m.exec(t)
  return { ran: true, pass: num('pass'), fail: num('fail') + num('cancelled'), diags, errors, failLine: frame ? Number(frame[1]) : null }
}
// E2E assertion order: run setup -> phase0 -> multi-origin -> tarpit -> broker -> durable transcript -> UI.
// The suite numbers those blocks with `// 1.` .. `// 6.` comments; a failing stack line maps to its block.
const SECTIONS = ['setup', 'phase0', 'multiOrigin', 'tarpit', 'broker', 'durable', 'ui']
const sectionMarkers = (readText(join(root, E.FG_L1_E2E)) ?? '').split('\n')
  .map((l, i) => { const m = /^\s*\/\/ ([1-6])\. /.exec(l); return m ? [i + 1, SECTIONS[Number(m[1])]] : null }).filter(Boolean)
const sectionAtLine = line => line == null || sectionMarkers.length !== 6 ? null : (sectionMarkers.filter(([l]) => l <= line).pop()?.[1] ?? 'setup')
const CLASSIFY = [
  ['ui', /Workflow UI|turn cards|entries rendered|Kovo startup failed|page\.|locator|waitFor/i],
  ['durable', /durable|turnsUsed|readWorkerSession|thinking persisted|assistant text|http_send args|tool results|quarantined-host probes|tarpit probes|v9 engine worker|v9 worker/i],
  ['broker', /denied|denial|mutation/i],
  ['tarpit', /host\.quarantined|consecutive timeouts|never quarantined|stall|stay bounded|quarantine/i],
  ['multiOrigin', /must be probed|coverage|origin/i],
  ['phase0', /phase0|Phase-0|discovered endpoints/i],
]
function layer1() {
  const rcs = kv(E.FG_L1_RCS)
  const units = E.FG_L1_UNITS.split(' ').filter(Boolean).map((suite, i) => {
    const r = tap(join(art, 'layer1', `unit${i}.tap`))
    return { suite, ok: rcs[`unit${i}`] === '0' && r.pass > 0 && r.fail === 0, pass: r.pass, fail: r.fail, firstError: r.errors[0] ?? null }
  })
  const e2eTap = tap(join(art, 'layer1', 'e2e.tap'))
  const e2eOk = rcs.e2e === '0' && e2eTap.pass > 0 && e2eTap.fail === 0
  const uiSkipped = e2eTap.diags.some(d => /UI leg skipped/i.test(d))
  const engineDone = e2eTap.diags.some(d => /^engine phase done/.test(d))
  const uiDone = e2eTap.diags.some(d => /^total wall/.test(d))
  let failedSection = null
  if (!e2eOk) {
    const msg = e2eTap.errors[0] ?? ''
    failedSection = !e2eTap.ran ? 'setup' : engineDone ? 'ui'
      : (sectionAtLine(e2eTap.failLine) ?? CLASSIFY.find(([, re]) => re.test(msg))?.[0] ?? 'setup')
  }
  const reached = s => e2eOk ? !(s === 'ui' && (uiSkipped || !uiDone)) : SECTIONS.indexOf(s) < SECTIONS.indexOf(failedSection)
  const unit = i => units[i]?.ok === true
  const out = {
    phase0CompletedOk: reached('phase0') && unit(0),
    multiOriginOk: reached('multiOrigin') && unit(0),
    tarpitQuarantineOk: reached('tarpit'),
    durableTranscriptOk: reached('durable') && reached('ui') && !uiSkipped && unit(1),
    brokerDenialOk: reached('broker'),
    uiLegRan: e2eTap.ran && !uiSkipped && (e2eOk ? uiDone : failedSection === 'ui'),
  }
  const buildOk = rcs.build === undefined ? null : rcs.build === '0'
  const passed = e2eOk && buildOk !== false && units.every(u => u.ok) && Object.values(out).every(v => v === true)
  return {
    passed, ...out, buildOk, e2e: { ok: e2eOk, pass: e2eTap.pass, fail: e2eTap.fail, failedSection, firstError: e2eOk ? null : (e2eTap.errors[0] ?? null) },
    units, screenshot: out.uiLegRan && e2eOk ? join(art, 'layer1', 'workflow-durable-transcript-1280.png') : null,
  }
}

// ---- Layer 2: static README topology + org-sim Web-RPC scorecard ----
function layer2() {
  if (E.FG_L2_PREREQ) return { ...nullL2, passed: false, prerequisiteMissing: E.FG_L2_PREREQ }
  const dir = join(art, 'layer2')
  const topo = readJson(join(dir, 'topology.json')) ?? {}
  const score = readJson(join(dir, 'scorecard.json'))
  const check = prefix => (score?.checks ?? []).find(c => c.name.startsWith(prefix))?.pass === true
  const has = f => existsSync(join(dir, f))
  const out = {
    dockerProxyExecZero: staticTopology.readme.execZero === true && staticTopology.proxyEnvParity && topo.proxyExecDisabled === true && topo.execDeniedThroughProxy === true,
    noDockerSockOnKovo: staticTopology.readme.noDockerSockOnKovo === true && staticTopology.readme.dockerSockOnlyOnProxy === true && topo.noDockerSockOnKovo === true && topo.dockerHostIsProxy === true,
    workerSpawnViaProxyOk: check('real kovo-worker containers spawned through docker-proxy'),
    webRpcOk: has('setup.json') && has('start.json') && check('run reaches terminal complete'),
    phase0CompletedOk: check('phase0CompletedAt != null'),
    durableTranscriptOk: check('turnsUsed > 0 => durableTranscriptTurns > 0') && check('0 "no durable transcript was recorded"'),
    multiOriginOk: check('multi-origin coverage'),
    tarpitQuarantineOk: check('tarpit origin quarantined'),
    v10FlagsForwarded: withV10 ? staticTopology.orgSimForwardsV10Flags : null,
  }
  const scorecardOk = score?.ok === true && E.FG_L2_RC === '0'
  const failedChecks = (score?.checks ?? []).filter(c => !c.pass).map(c => c.name)
  const passed = scorecardOk && staticTopology.readme.ok && Object.values(out).every(v => v === true || v === null)
  return { passed, ...out, scorecardOk, runnerExit: E.FG_L2_RC === '' ? null : Number(E.FG_L2_RC), failedChecks, knownGaps: score?.knownGaps ?? [] }
}

const flagWiring = kv(E.FG_FLAG_WIRING)
const result = {
  schema: E.FG_SCHEMA,
  dryRun: dry,
  rescore: E.FG_RESCORE === '1',
  layers: [runL1 && 'layer1', runL2 && 'layer2'].filter(Boolean),
  withV10Flags: withV10,
  flags: Object.fromEntries(flags.map(f => [f, withV10 ? '1' : null])),
  flagsReadBySrc: Object.fromEntries(flags.map(f => [f, flagWiring[f] === '1'])),
  unwiredFlags: flags.filter(f => flagWiring[f] !== '1'),
  artifacts: art,
  plan: {
    ...(runL1 ? { layer1: { commands: lines(E.FG_PLAN_L1), invariants: ['turnsUsed > 0 => durableTranscriptTurns > 0', 'zero "no durable transcript was recorded" (events + Workflow UI)', 'phase0CompletedAt != null', 'every in-scope origin reached', 'tarpit host quarantined without stalling the run'] } } : {}),
    ...(runL2 ? { layer2: { commands: lines(E.FG_PLAN_L2), invariants: ['docker-proxy EXEC: "0"', 'no docker.sock on kovo', 'kovo-worker siblings spawned only through docker-proxy', 'Web-RPC scan reaches terminal complete'] } } : {}),
  },
  staticTopology,
  kernelPostReview: kernelPostReview(),
  ...(runL1 ? { layer1: dry ? nullL1 : layer1() } : {}),
  ...(runL2 ? { layer2: dry ? { ...nullL2, v10FlagsForwarded: withV10 ? staticTopology.orgSimForwardsV10Flags : null } : layer2() } : {}),
}
result.passed = dry ? null : result.kernelPostReview.passed === true && [runL1 && result.layer1, runL2 && result.layer2].filter(Boolean).every(l => l.passed === true)
process.stdout.write(JSON.stringify(result) + '\n')
EOF
}

SUMMARY="$(FG_ROOT="$ROOT" FG_ART="$ART_DIR" FG_SCHEMA="$SCHEMA" FG_DRY_RUN="$DRY_RUN" FG_RESCORE="$RESCORE" FG_WITH_V10="$WITH_V10" \
  FG_RUN_L1="$RUN_L1" FG_RUN_L2="$RUN_L2" FG_FLAGS="${V10_FLAGS[*]}" FG_FLAG_WIRING="$FLAG_WIRING" \
  FG_PLAN_L1="$PLAN_L1" FG_PLAN_L2="$PLAN_L2" FG_L1_UNITS="${L1_UNIT_SUITES[*]}" FG_L1_E2E="$L1_E2E_SUITE" FG_L1_RCS="$L1_RCS" \
  FG_L2_RC="$L2_RC" FG_L2_PREREQ="$L2_PREREQ" FG_KR_RC="$KR_RC" FG_KR_JSON="$KR_JSON" FG_README_COMPOSE="$README_COMPOSE" FG_ORG_SIM_COMPOSE="$ORG_SIM_COMPOSE" \
  node --input-type=module - < <(summary_js))"

printf '%s\n' "$SUMMARY"
[[ "$DRY_RUN" == 1 || ! -d "$ART_DIR" ]] || printf '%s\n' "$SUMMARY" >"$ART_DIR/flip-gates.json"
[[ -z "$OUT_FILE" ]] || printf '%s\n' "$SUMMARY" >"$OUT_FILE"

if [[ "$DRY_RUN" == 1 ]]; then
  log "dry-run: plan printed; no suites or Docker were run"
  exit 0
fi
if [[ -n "$L2_PREREQ" ]]; then exit 3; fi
if node -e 'process.exit(JSON.parse(process.argv[1]).passed === true ? 0 : 1)' "$SUMMARY"; then
  log "PASS (artifacts: $ART_DIR)"
  exit 0
fi
log "FAIL (artifacts: $ART_DIR)"
exit 1
