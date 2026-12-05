#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Kovo Zero-LLM Flight Gate — pre-benchmark sanity gate.
#
# Runs in <20s wall-clock at $0.00 of model spend (every suite it touches is a
# deterministic loopback simulator / property fuzzer that never calls a model):
#   1. fast static AST boundary checks (WS-20 + egress/loopback allowlists);
#   2. every zero-LLM simulator, state-machine, kernel property-fuzz, and chaos
#      suite discovered under tests/sim, tests/kernel-prop, and tests/chaos —
#      including the REQUIRED default-ON Recall v10 replay suite
#      (tests/sim/recall-default-on-replay.test.ts: all 4 Recall v10 flags UNSET), which
#      the gate refuses to run without so the production default path stays guarded.
#
# Exits non-zero on any failure. Absent or empty suites directories are fine
# (the gate runs cleanly both on an isolated stream and once all streams merge).
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

GATE_START_NS="$(date +%s%N)"
elapsed_tenths() { echo $(( ($(date +%s%N) - GATE_START_NS) / 100000000 )) ; }
print_banner() {
  local status="$1" tenths
  tenths="$(elapsed_tenths)"
  printf 'sim-gate: %s (%d.%01ds, $0.00 LLM)\n' "$status" "$((tenths / 10))" "$((tenths % 10))"
}
trap 'code=$?; if [ "$code" -ne 0 ]; then print_banner FAIL >&2; fi' EXIT

echo '==> sim-gate [1/2]: fast static AST / WS-20 boundary checks'
if command -v tsx >/dev/null 2>&1; then
  tsx scripts/check-boundaries-fast.ts
else
  node scripts/check-boundaries-fast.ts
fi

echo '==> sim-gate [2/2]: discovering zero-LLM flight suites (tests/sim, tests/kernel-prop, tests/chaos)'
SIM_TESTS=()
shopt -s nullglob
for suite_dir in tests/sim tests/kernel-prop tests/chaos; do
  for candidate in "$suite_dir"/*.test.ts; do
    [ -f "$candidate" ] && SIM_TESTS+=("$candidate")
  done
done
shopt -u nullglob

if [ "${#SIM_TESTS[@]}" -eq 0 ]; then
  echo 'sim-gate: FAIL — no zero-LLM test files discovered under tests/sim, tests/kernel-prop, or tests/chaos.' >&2
  exit 1
fi

# Required suites: fail closed if a rename/delete would silently drop the default-ON Recall v10 guard or the
# Synth-LLM `/v1/responses` SSE property gate (ideal oracle / schema explorer / chaos + liar / ddmin shrinker).
REQUIRED_SIM_TESTS=(
  tests/sim/recall-default-on-replay.test.ts
  tests/sim/synth-llm-ideal-and-schema.test.ts
  tests/sim/synth-llm-property.test.ts
)
for required in "${REQUIRED_SIM_TESTS[@]}"; do
  found=0
  for candidate in "${SIM_TESTS[@]}"; do [ "$candidate" = "$required" ] && found=1 && break; done
  if [ "$found" -ne 1 ]; then
    echo "sim-gate: FAIL — required zero-LLM suite missing: $required (required replay / Synth-LLM property guard)." >&2
    exit 1
  fi
done

printf '==> sim-gate: running %d zero-LLM suite(s) via node --test\n' "${#SIM_TESTS[@]}"
node --test "${SIM_TESTS[@]}"

print_banner PASS
