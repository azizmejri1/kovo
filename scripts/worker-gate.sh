#!/usr/bin/env bash
# Mandatory pre-handoff behavioral merge gate (`cq-3-merge-gate`).
# Fast (<60s): typecheck (seeded incremental `tsc`) + v8 contamination lint +
# production-dependency reachability (`check-prod-deps.ts`, `npm ci --omit=dev`) +
# fast static AST boundary check (`check-boundaries-fast.ts`, WS-20 RegExp/egress) +
# contract-change trailer lint + wiring invariants + quarantine/orphan check +
# all non-quarantined fast unit suites in parallel + optional targeted slice.
#
# Narrow-diff scoping (fail-closed):
#   - Only activates when `KOVO_GATE_FULL != 1`, `--full` was NOT passed, a valid
#     non-empty changed-file list is resolved against base (`KOVO_GATE_BASE_REF` /
#     `KOVO_CONTRACT_BASE` / merge-base against `main`), and ZERO files touch
#     `src/`, `scripts/`, `worker/`, `benchmarks/`, `public/`, `tsconfig*.json`,
#     `package*.json`, `tests/parity/`, `.githooks/`, confirmation-kernel files,
#     or non-`*.test.ts` helpers/fixtures under `tests/`.
#   - Pure non-code diffs (e.g. `.github/**`, `docs/**`, `plans/**`, `.agents/**`,
#     `.opencode/**`, and `**/*.md` outside the denied roots above — so `src/skills/*.md`
#     prompt skills always gate FULL) skip `tsc`, `vite build`, and the fast-suite corpus
#     while still enforcing all fast static & trailer guards (`check-unwired.ts` still runs
#     whenever `ARCHITECTURE.md` changed). Only "doc-pinned" suites — top-level
#     `tests/*.test.ts` that read a touched doc by path — run, scoped and without `tsc`.
#   - Test-only diffs (top-level `tests/*.test.ts` + optional non-code files) run
#     seeded incremental `tsc` and ONLY the touched `tests/*.test.ts` file(s).
#   - Any code/config/helper change or undetermined/empty diff fails closed to FULL.
#   - Opt-in graph scoping (`--scope=graph` / `KOVO_GATE_GRAPH_SCOPE=1`; default OFF until the nightly
#     escape audit proves zero missed failures): a diff that would fail closed to FULL only because of
#     the changed PATHS (e.g. a non-kernel `src/**` edit) is re-planned by `scripts/lib/test-impact.ts`
#     (mode=graph): tsc + check-unwired + the T1 kernel spine + cassette replay + every fast suite in the
#     transitive reverse-import closure of the change. It still fails closed to FULL for kernel/storage/
#     boundary/execution.ts/scripts/config/QUARANTINE/.github paths, graph errors, or a >40% closure.
#
# Usage:
#   scripts/worker-gate.sh [--app <app> --class <class> [--seed N] [--split dev|heldout]]
#   scripts/worker-gate.sh --full        # forces full gate + additionally runs reverify-v5.sh --full
#   scripts/worker-gate.sh --print-plan  # print resolved narrow/full scope plan JSON and exit 0
#   scripts/worker-gate.sh --print-static-checks  # print the static-check spec TSV and exit 0
#   scripts/worker-gate.sh --preflight   # worker pre-handoff mode (<=15s): every static/AST/size/
#                                        # contract/verdict-flip/fix-provenance/unwired check +
#                                        # incremental tsc; NO fast suites, NO vite build. Never
#                                        # authoritative: merge-stream.sh always runs the full gate.
#   KOVO_GATE_FULL=1 scripts/worker-gate.sh  # forces full fast gate (disables narrow scoping)
#   scripts/worker-gate.sh --scope=graph     # opt-in reverse-import-graph scoping (KOVO_GATE_GRAPH_SCOPE=1)
#
# Fail-fast (full mode): static checks, tsc, and check-unwired run concurrently with the fast
# suites, each in its own process group. The instant any of them fails, the fast-suite process
# group is killed; sibling static checks get KOVO_GATE_FAILFAST_GRACE_S (default 8s) to finish so
# every static failure is printed, then any still-running check is killed and reported ABORTED.
#
# A branch must not be handed off unless this exits 0.
set -uo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
FULL=0
FORCE_FULL_SCOPE="${KOVO_GATE_FULL:-0}"
PRINT_PLAN=0
PRINT_STATIC_CHECKS=0
PREFLIGHT=0
GRAPH_SCOPE="${KOVO_GATE_GRAPH_SCOPE:-0}"
SLICE_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) FULL=1; FORCE_FULL_SCOPE=1; shift;;
    --preflight) PREFLIGHT=1; shift;;
    --print-plan) PRINT_PLAN=1; shift;;
    --scope=graph) GRAPH_SCOPE=1; shift;;
    --scope) [[ "${2:-}" == "graph" ]] || { echo "worker-gate: --scope only supports 'graph'" >&2; exit 2; }; GRAPH_SCOPE=1; shift 2;;
    --app|--class|--seed|--split) SLICE_ARGS+=("$1" "${2:?}"); shift 2;;
    --print-static-checks) PRINT_STATIC_CHECKS=1; shift;;
    -h|--help) sed -n '2,49p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if (( PREFLIGHT == 1 )) && (( FULL == 1 || ${#SLICE_ARGS[@]} > 0 )); then
  echo "worker-gate: --preflight cannot be combined with --full or a targeted slice" >&2
  exit 2
fi

cd "$ROOT"

# Static/AST/trailer check registry: the single authoritative list (`label<TAB>node<TAB>script<TAB>args`).
# `static_check` only declares; `static_checks_launch` (below) executes the whole list in one
# `scripts/run-static-checks.ts` process. `--print-static-checks` dumps it for the standalone runner.
STATIC_LABELS=()
STATIC_SPECS=()
static_check() {
  local label="$1"; shift
  local IFS=$'\t'
  STATIC_LABELS+=("$label")
  STATIC_SPECS+=("${label}"$'\t'"$*")
}
static_checks_declare() {
  static_check "v8 anti-contamination lint" node scripts/check-v8-contamination.ts
  static_check "fixture-contamination ratchet lint" node scripts/check-fixture-contamination.ts
  static_check "direct DB writes ratchet" node scripts/check-direct-db-writes.ts
  static_check "run-scoped state ratchet" node scripts/check-run-scoped-state.ts
  static_check "clone & safety-primitive dedup ratchet" node scripts/check-clones.ts
  static_check "function growth & file size baseline ratchet" node scripts/check-function-growth.ts --baseline
  static_check "test-shape source-text regex ratchet" node scripts/check-test-shape.ts
  static_check "security-optional & test-seam boundary ratchet" node scripts/check-security-optional.ts
  static_check "empty-catch lifecycle settlement ratchet" node scripts/check-empty-catch.ts
  static_check "exhaustive union switch lint" node scripts/check-exhaustive.ts
  static_check "kernel purity ratchet (strict verdict-core)" node scripts/check-kernel-purity.ts --strict-verdict-core
  static_check "layer boundary DAG ratchet" node scripts/check-layer-boundaries.ts
  static_check "fast static AST boundary check (WS-20 RegExp/egress)" node scripts/check-boundaries-fast.ts
  static_check "v9 no prose-regex & RegExp ratchet" node scripts/check-no-prose-regex.ts
  # Semantic-regex / semantic-wordlist ban + per-file downward-only ratchet + identifier tombstones (<1.5s,
  # parser-only over src/server). Exports main() (in-process runner). Registered only when the tree ships the
  # ratchet (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-no-semantic-regex.ts && -f scripts/semantic-regex-ratchet.json ]]; then
    static_check "semantic-regex & wordlist ban (monotonic ratchet, tombstones)" node scripts/check-no-semantic-regex.ts
  fi
  # C8-S4 operation-identity guard (<1s, parser-only): dedup/fingerprint/trace-proof keys flow through
  # mintOperationKey, never a raw `METHOD path` string. Exports main() (in-process runner). Registered only
  # when the tree ships the operation-key primitive (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-operation-identity.ts && -f src/server/protocol/operation-key.ts ]]; then
    static_check "operation-identity guard (canonical opkey for dedup/fingerprint/trace-proof)" node scripts/check-operation-identity.ts
  fi
  # Zero-arbitrary-caps AST guard (Council 7, <2s, parser-only over src/server minus kernel/tests): literal
  # `.slice(0, N)` / `.splice(N)` draws, MAX_/DEFAULT_/_CAP/topN count constants outside run-safety-budgets.ts,
  # literal-limit / unpaged store reads, and engine/discovery word-list regexes, under a per-file down-only
  # ratchet (scripts/arbitrary-caps-baseline.json). Exports main() (in-process runner). Registered only when the
  # tree ships the baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-no-arbitrary-caps.ts && -f scripts/arbitrary-caps-baseline.json ]]; then
    static_check "no-arbitrary-caps AST guard (monotone per-file ratchet)" node scripts/check-no-arbitrary-caps.ts
  fi
  static_check "extension footprint schema check" node scripts/check-extension-footprint.ts --self-check
  # Bug-museum test-signal canary (~2s): injects each escaped-class fault into a scratch tree and
  # requires the finding ledger to flag its expected row (kill rate must stay N/N; baseline green).
  # Exports main() (in-process runner); it spawns ledger children itself. Registered only when the tree
  # ships the ledger runner (synthetic fixture mini-repos copy worker-gate.sh without tests/scenarios/).
  if [[ -f scripts/check-test-signal.ts && -f tests/scenarios/run-ledger.ts ]]; then
    static_check "bug-museum test-signal canary (finding ledger kill rate)" node scripts/check-test-signal.ts
  fi
  # Confirmation-kernel structural ratchet (<1s, hermetic): line length, file bytes, and duplicated
  # is2xx / denied-status helper counts over scripts/kernel-manifest.json never exceed
  # scripts/kernel-guards-baseline.json.
  # Exports main() (in-process runner). Registered only when the tree ships the baseline (synthetic fixture
  # mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-kernel-guards.ts && -f scripts/kernel-guards-baseline.json ]]; then
    static_check "kernel structural guards ratchet (line length, bytes, helper dedup)" node scripts/check-kernel-guards.ts
  fi
  # C8-S1 raw HTTP status-literal scan over kernel-manifest files (<0.5s, TS-AST): reports remaining raw
  # status heuristics that should fold through TypedOutcome; fails closed on an unreadable manifest.
  # Exports main() (in-process runner). Registered only when the tree ships the kernel manifest (synthetic
  # fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-status-literals.ts && -f scripts/kernel-manifest.json ]]; then
    static_check "kernel raw HTTP status-literal scan (TypedOutcome migration)" node scripts/check-status-literals.ts
  fi
  # AGENTS.md hard 22 KB cap (<1ms): agy truncates AGENTS.md near ~24 KB, silently dropping its bottom
  # sections. Exports main() (in-process runner). Registered only when the tree ships AGENTS.md.
  if [[ -f scripts/check-agents-md-size.ts && -f AGENTS.md ]]; then
    static_check "AGENTS.md 22 KB size cap" node scripts/check-agents-md-size.ts
  fi
  # C8-S6 (<100ms): matrix-sweep actors resolve only through the N-tenant x M-role PrincipalTopologyGraph — no
  # tenant-label literals/preferences, no role-literal actor picks, no local victim resolvers. Exports main().
  # Registered only when the tree ships the topology module (synthetic fixture mini-repos copy worker-gate.sh
  # without it).
  if [[ -f scripts/check-principal-topology.ts && -f src/server/engine/principal-topology.ts ]]; then
    static_check "principal-topology guard (no 2-tenant singleton resolver)" node scripts/check-principal-topology.ts
  fi
  # Plan L3 S5 / M4 seam-reachability guard (<1.5s, parser-only): zero NEW pipeline feature flags (down-only
  # ratchet in scripts/pipeline-flags-baseline.json), every executeInvestigatorAction tool has an OPTION7_PI_TOOLS
  # schema, prove_hypothesis stays wired (schema + dispatch + prompt), no new orphan/phantom skills. Exports main().
  # Registered only when the tree ships the baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-seam-reachability.ts && -f scripts/pipeline-flags-baseline.json ]]; then
    static_check "seam reachability + zero-new-pipeline-flags ratchet" node scripts/check-seam-reachability.ts
  fi
  # C15-1E architecture anti-entropy ratchets (<0.5s, one text pass + 3-file AST over src/server): monotone
  # down-only per-key counts for G2 composition-root constructions, G3 optional DI-bag fields, G4 duplicate
  # tool-name sets, G5 process.env reads / `= process.env` defaults, G7 >=300-char packed lines and engine
  # effective lines (max(lines, ceil(bytes/100))). Exports main(). Registered only when the tree ships the
  # baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-architecture-ratchets.ts && -f scripts/architecture-ratchets-baseline.json ]]; then
    static_check "architecture anti-entropy ratchets (G2/G3/G4/G5/G7 monotone)" node scripts/check-architecture-ratchets.ts
  fi
  # OXFMT-SETUP step 1 changed-files formatter gate (<0.5s): new + already-canonical changed files must be
  # oxfmt-canonical; legacy files only fail on NEW >140-char packed lines; kernel files are skipped. Exports
  # main(). Registered only when the tree ships the script, config and binary (synthetic fixture mini-repos
  # copy worker-gate.sh without them). No explicit base -> the script's main/origin/main/HEAD~1 fallback.
  if [[ -f scripts/check-oxfmt-changed.mjs && -f .oxfmtrc.json && -x node_modules/.bin/oxfmt ]]; then
    local fmt_base="${KOVO_GATE_BASE_REF:-${KOVO_CONTRACT_BASE:-}}"
    if [[ -n "$fmt_base" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$fmt_base"
    else
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs
    fi
  fi
  # Every static bare-package import reachable at runtime (scripts/serve.ts closure + src/server/**, plus
  # bundler externals in build/server/** whenever it exists, e.g. on merge-stream's merged tree) must
  # survive `npm ci --omit=dev` (v0.0.3 container boot crash: ERR_MODULE_NOT_FOUND 'typescript').
  static_check "production dependency reachability (npm ci --omit=dev)" node scripts/check-prod-deps.ts
  local contract_base="${KOVO_CONTRACT_BASE:-${KOVO_GATE_BASE_REF:-}}"
  if [[ -n "$contract_base" ]]; then
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts --base "$contract_base"
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts --base "$contract_base"
    static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base "$contract_base"
  else
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts
    if [[ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" != "main" ]] && git rev-parse --verify main^{commit} >/dev/null 2>&1; then
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base main
    else
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --head
    fi
  fi
}
if (( PRINT_STATIC_CHECKS == 1 )); then
  static_checks_declare
  printf '%s\n' "${STATIC_SPECS[@]}"
  exit 0
fi

# Guard the coordinator's primary checkout on main: a subagent writing here instead of its worktree
# corrupts production runs (seen: a TS parameter property broke `Execution --no-llm`).
# Primary checkouts have a `.git` directory; linked worktrees have a `.git` file.
if [[ "$PRINT_PLAN" -eq 0 && -d "$ROOT/.git" && "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" == "main" ]]; then
  if [[ "${WORKER_GATE_ALLOW_DIRTY_MAIN:-0}" != "1" && -n "$(git status --porcelain -uno 2>/dev/null | head -1)" ]]; then
    echo "FAIL: main checkout has uncommitted tracked changes; subagents must work in their worktrees (coordinator override: WORKER_GATE_ALLOW_DIRTY_MAIN=1)." >&2
    git status --porcelain -uno | head -5 >&2
    exit 1
  fi
fi

# Classify the diff (fail-closed) to decide full vs narrow scoping.
SCOPE_PLAN_JSON="$(
  ROOT_DIR="$ROOT" \
  FORCE_FULL_SCOPE="$FORCE_FULL_SCOPE" \
  SLICE_COUNT="${#SLICE_ARGS[@]}" \
  GRAPH_SCOPE="$GRAPH_SCOPE" \
  KOVO_GATE_BASE_REF="${KOVO_GATE_BASE_REF:-}" \
  KOVO_CONTRACT_BASE="${KOVO_CONTRACT_BASE:-}" \
  node - <<'EOF'
const { execFileSync, spawnSync } = require('node:child_process');
const { existsSync, lstatSync, readFileSync, readdirSync } = require('node:fs');
const { join } = require('node:path');

const root = process.env.ROOT_DIR || process.cwd();
const forceFull = process.env.FORCE_FULL_SCOPE === '1';
const sliceCount = Number(process.env.SLICE_COUNT || '0');
const explicitBase = (process.env.KOVO_GATE_BASE_REF || process.env.KOVO_CONTRACT_BASE || '').trim();

function git(...args) {
  return execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
}

function gitOk(...args) {
  try {
    return git(...args);
  } catch {
    return null;
  }
}

function fullPlan(reason, extra = {}) {
  return {
    mode: 'full',
    reason,
    baseRef: extra.baseRef ?? null,
    changedFiles: extra.changedFiles ?? [],
    runTsc: true,
    runUnwired: true,
    fastTestMode: 'full',
    scopedTestFiles: [],
    ...(extra.graphEligible ? { graphEligible: true } : {}),
  };
}

// A FULL verdict caused only by the changed PATHS (not forced/slice/git/base failures) may be
// re-planned by the opt-in reverse-import graph (`scripts/lib/test-impact.ts` re-applies every
// fail-closed rule itself). Any selector failure keeps the FULL plan.
function applyGraphScope(plan) {
  if (process.env.GRAPH_SCOPE !== '1' || plan.mode !== 'full' || !plan.graphEligible) return plan;
  const selector = join(root, 'scripts', 'lib', 'test-impact.ts');
  const keepFull = (why) => ({ ...plan, reason: `${plan.reason} [graph scope: ${why}]` });
  if (!existsSync(selector)) return keepFull('scripts/lib/test-impact.ts missing');
  const res = spawnSync(process.execPath, [selector, '--root', root, '--changed-stdin'], {
    cwd: root,
    input: plan.changedFiles.join('\n'),
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_FULL: '0' },
    timeout: 30000,
  });
  let impact;
  try {
    impact = JSON.parse(res.stdout);
  } catch {
    return keepFull(`selector failed (exit ${res.status ?? res.signal})`);
  }
  if (res.status !== 0 || !impact || impact.mode !== 'scoped' || !Array.isArray(impact.selectedTests)
      || impact.selectedTests.length === 0) {
    return keepFull(`full — ${impact?.reason ?? 'no result'}`);
  }
  return {
    mode: 'graph',
    reason: impact.reason,
    baseRef: plan.baseRef,
    changedFiles: plan.changedFiles,
    runTsc: true,
    runUnwired: true,
    fastTestMode: 'scoped',
    scopedTestFiles: impact.selectedTests,
    graph: {
      alwaysOn: impact.alwaysOnTests.length,
      closure: impact.closureTests.length,
      opaque: impact.opaqueTests.length,
      fastTestCount: impact.fastTestCount,
      elapsedMs: impact.elapsedMs,
    },
  };
}

function classify() {
  if (forceFull) {
    return fullPlan('forced full gate (KOVO_GATE_FULL=1 or --full)');
  }
  if (sliceCount > 0) {
    return fullPlan('targeted slice requested');
  }

  let baseSha = null;
  if (explicitBase) {
    baseSha = gitOk('rev-parse', '--verify', `${explicitBase}^{commit}`);
    if (!baseSha) {
      return fullPlan(`base ref '${explicitBase}' could not be resolved`);
    }
  } else {
    const branch = gitOk('rev-parse', '--abbrev-ref', 'HEAD');
    if (!branch) {
      return fullPlan('not inside a git repository');
    }
    if (branch !== 'main' && gitOk('rev-parse', '--verify', 'main^{commit}')) {
      baseSha = gitOk('merge-base', 'main', 'HEAD');
    } else if (branch !== 'main' && gitOk('rev-parse', '--verify', 'origin/main^{commit}')) {
      baseSha = gitOk('merge-base', 'origin/main', 'HEAD');
    } else if (branch === 'main') {
      baseSha = gitOk('rev-parse', '--verify', 'HEAD^{commit}');
    }
    if (!baseSha) {
      return fullPlan('base commit could not be determined');
    }
  }

  const changedSet = new Set();
  const addLines = (raw) => {
    if (!raw) return;
    for (const line of raw.split(/\r?\n/)) {
      const f = line.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (f) changedSet.add(f);
    }
  };

  // Committed diff against base (two-dot when baseSha is ancestor of HEAD, else merge-base diff).
  let committedDiff = null;
  if (gitOk('merge-base', '--is-ancestor', baseSha, 'HEAD') !== null) {
    committedDiff = gitOk('diff', '--name-only', baseSha, 'HEAD');
  } else {
    committedDiff = gitOk('diff', '--name-only', `${baseSha}...HEAD`);
  }
  if (committedDiff === null) {
    return fullPlan('failed to compute git diff against base', { baseRef: baseSha });
  }
  addLines(committedDiff);

  // Staged, unstaged, and untracked non-ignored working-tree changes.
  // Ignore ephemeral directory symlinks (`node_modules`, `worker/node_modules`, `build`)
  // created by `merge-stream.sh`/worktree setups (git's trailing-slash `.gitignore` rules
  // like `/build/` do not match symlinks).
  const EPHEMERAL_WORKTREE_SYMLINKS = new Set(['node_modules', 'worker/node_modules', 'build']);
  const staged = gitOk('diff', '--cached', '--name-only');
  const unstaged = gitOk('diff', '--name-only');
  const untracked = gitOk('ls-files', '--others', '--exclude-standard');
  if (staged === null || unstaged === null || untracked === null) {
    return fullPlan('failed to inspect working tree status', { baseRef: baseSha });
  }
  addLines(staged);
  addLines(unstaged);
  if (untracked) {
    for (const line of untracked.split(/\r?\n/)) {
      const f = line.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (!f) continue;
      if (EPHEMERAL_WORKTREE_SYMLINKS.has(f)) {
        try {
          if (lstatSync(join(root, f)).isSymbolicLink()) continue;
        } catch {}
      }
      changedSet.add(f);
    }
  }

  const changedFiles = [...changedSet].sort();
  if (changedFiles.length === 0) {
    return fullPlan('empty changed-file list', { baseRef: baseSha, changedFiles });
  }

  // Load confirmation-kernel manifest if present (fail-closed guard).
  const kernelFiles = new Set();
  const manifestPath = join(root, 'scripts', 'kernel-manifest.json');
  if (existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
      if (Array.isArray(manifest?.files)) {
        for (const f of manifest.files) {
          if (typeof f === 'string' && f.trim()) kernelFiles.add(f.trim());
        }
      }
    } catch {
      return fullPlan('failed to parse scripts/kernel-manifest.json', { baseRef: baseSha, changedFiles });
    }
  }

  const DENIED_PREFIXES = [
    'src/',
    'scripts/',
    'worker/',
    'benchmarks/',
    'public/',
    'tests/parity/',
    '.githooks/',
    'drizzle/',
    'local-lab/',
    'dist/',
  ];
  const DENIED_EXACT_OR_RE = [
    /^tsconfig[^/]*\.json$/i,
    /^package[^/]*\.json$/i,
  ];
  const TOP_LEVEL_TEST_RE = /^tests\/[^/]+\.test\.ts$/;
  const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs|sh|bash|zsh|sql|py|rb|go|rs|c|cc|cpp|h|hpp)$/i;
  const ALLOWED_NON_CODE_ROOT_RE = /^(?:[^/]+\.md|LICENSE(?:\.[^/]+)?|\.gitignore|\.dockerignore|\.env\.example|\.editorconfig|\.gitattributes|\.nvmrc|\.node-version|CODEOWNERS|CITATION\.cff)$/i;
  const NON_CODE_DIR_PREFIXES = ['.github/', 'docs/', 'plans/', '.agents/', '.opencode/'];
  const NON_CODE_MARKDOWN_RE = /\.md$/i;

  const touchedTests = [];
  const nonCodeFiles = [];
  let hasTsFiles = false;
  let touchesArchitectureDoc = false;

  for (const f of changedFiles) {
    if (kernelFiles.has(f)) {
      return fullPlan(`touches confirmation-kernel file: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (DENIED_PREFIXES.some((p) => f.startsWith(p))) {
      return fullPlan(`touches code/config path: ${f}`, { baseRef: baseSha, changedFiles, graphEligible: true });
    }
    if (DENIED_EXACT_OR_RE.some((re) => re.test(f))) {
      return fullPlan(`touches project config file: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (f.startsWith('tests/')) {
      if (!TOP_LEVEL_TEST_RE.test(f)) {
        return fullPlan(`touches non-test or nested path under tests/: ${f}`, { baseRef: baseSha, changedFiles, graphEligible: true });
      }
      if (!existsSync(join(root, f))) {
        return fullPlan(`deleted/missing test file requires full inventory check: ${f}`, { baseRef: baseSha, changedFiles });
      }
      touchedTests.push(f);
      hasTsFiles = true;
      continue;
    }

    // Strict allowlist for non-code paths. Agent skill/hook docs (`.agents/**`, `.opencode/**`)
    // and Markdown anywhere else are non-code; Markdown under a DENIED_PREFIXES root (notably the
    // runtime prompt skills `src/skills/*.md`, and benchmark/local-lab specs read by harnesses)
    // already failed closed to FULL above. Code-extension files (e.g. `.opencode/**/*.sh`) never
    // qualify.
    const inAllowedNonCodeDir = NON_CODE_DIR_PREFIXES.some((p) => f.startsWith(p));
    const isAllowedNonCode =
      (inAllowedNonCodeDir && !CODE_EXT_RE.test(f)) ||
      ALLOWED_NON_CODE_ROOT_RE.test(f) ||
      NON_CODE_MARKDOWN_RE.test(f);

    if (!isAllowedNonCode) {
      return fullPlan(`path outside narrow allowlist: ${f}`, { baseRef: baseSha, changedFiles });
    }
    if (f === 'ARCHITECTURE.md') {
      touchesArchitectureDoc = true;
    }
    nonCodeFiles.push(f);
  }

  // Doc-pinned suites: a narrow non-code diff still runs (scoped, no tsc) every top-level
  // tests/*.test.ts that reads a touched non-code file by literal path (`'.agents/skills/x/SKILL.md'`)
  // or by path segments (`join(ROOT, '.agents', 'skills', 'x', 'SKILL.md')`), so a doc/skill edit can
  // never silently break a suite that pins that doc's contract. Unreadable test dir => fail closed.
  const docPinnedTests = [];
  if (nonCodeFiles.length > 0) {
    let testNames;
    try {
      testNames = readdirSync(join(root, 'tests')).filter((n) => n.endsWith('.test.ts')).sort();
    } catch {
      return fullPlan('failed to scan tests/ for doc-pinned suites', { baseRef: baseSha, changedFiles });
    }
    const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const matchers = nonCodeFiles.map((f) => {
      const segs = f.split('/').map(escapeRe);
      return { literal: f, segments: segs.length > 1 ? new RegExp(segs.join(`['"\`]\\s*,\\s*['"\`]`)) : null };
    });
    for (const name of testNames) {
      const rel = `tests/${name}`;
      if (touchedTests.includes(rel)) continue;
      let src;
      try {
        src = readFileSync(join(root, rel), 'utf8');
      } catch {
        continue;
      }
      if (matchers.some((m) => src.includes(m.literal) || (m.segments && m.segments.test(src)))) {
        docPinnedTests.push(rel);
      }
    }
  }
  const scopedTestFiles = [...touchedTests, ...docPinnedTests];

  // Note on check-unwired.ts: it scans `src/`, `scripts/`, `worker/`, `tests/`, `scripts/unwired-baseline.json`,
  // and `ARCHITECTURE.md`; its pass/fail verdict only depends on `src/`, `scripts/`, `worker/`,
  // `scripts/unwired-baseline.json`, and `ARCHITECTURE.md` (tests/** never change cycles, unwired exports, or
  // ARCHITECTURE.md citations). Therefore narrow diffs only need check-unwired.ts when ARCHITECTURE.md changed.
  return {
    mode: 'narrow',
    reason: touchedTests.length > 0
      ? `narrow test-only diff (${touchedTests.length} test file(s), ${changedFiles.length} total file(s))`
      : `narrow non-TS diff (${changedFiles.length} file(s))`,
    baseRef: baseSha,
    changedFiles,
    runTsc: hasTsFiles,
    runUnwired: touchesArchitectureDoc,
    fastTestMode: scopedTestFiles.length > 0 ? 'scoped' : 'skip',
    scopedTestFiles,
    docPinnedTestFiles: docPinnedTests,
  };
}

process.stdout.write(JSON.stringify(applyGraphScope(classify())));
EOF
)"

if (( PRINT_PLAN == 1 )); then
  printf '%s\n' "$SCOPE_PLAN_JSON"
  exit 0
fi

SCOPE_MODE="full"
SCOPE_REASON="default full gate"
RUN_TSC=1
RUN_UNWIRED=1
FAST_TEST_MODE="full"
CHANGED_FILE_COUNT=0
SCOPED_TEST_FILES=()

eval "$(
  SCOPE_PLAN_JSON="$SCOPE_PLAN_JSON" node - <<'EOF'
const plan = JSON.parse(process.env.SCOPE_PLAN_JSON || '{}');
const sh = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
console.log(`SCOPE_MODE=${sh(plan.mode || 'full')}`);
console.log(`SCOPE_REASON=${sh(plan.reason || 'default full gate')}`);
console.log(`RUN_TSC=${plan.runTsc === false ? 0 : 1}`);
console.log(`RUN_UNWIRED=${plan.runUnwired === false ? 0 : 1}`);
console.log(`FAST_TEST_MODE=${sh(plan.fastTestMode || 'full')}`);
console.log(`CHANGED_FILE_COUNT=${Array.isArray(plan.changedFiles) ? plan.changedFiles.length : 0}`);
const files = Array.isArray(plan.scopedTestFiles) ? plan.scopedTestFiles : [];
console.log(`SCOPED_TEST_FILES=(${files.map(sh).join(' ')})`);
EOF
)"

if (( PREFLIGHT == 1 )); then
  # Preflight never runs behavioral suites (and therefore never needs the vite prebuild);
  # check-prod-deps still runs and scans build/server/** only when it already exists.
  FAST_TEST_MODE="skip"
fi

gate_t0="$(date +%s)"
fail=0
step() { printf '\n== %s\n' "$1"; }
run() { step "$1"; shift; if "$@"; then :; else echo "FAILED: $1" >&2; fail=1; fi; }

step "gate scope"
echo "mode=${SCOPE_MODE} (${SCOPE_REASON})"
if (( PREFLIGHT == 1 )); then
  echo "preflight=1 (static + trailer + tsc + unwired only; fast suites and vite build skipped; NOT a merge gate)"
fi

GATE_LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-worker-gate-XXXXXX")"

# Every background check runs in its OWN process group (`set -m` while forking) so fail-fast can
# kill a whole subtree (run-fast-tests.sh -> node --test -> suites) with one `kill -- -<pgid>`.
# Completion is signalled by an rc file (never by zombie-prone `kill -0` alone).
BG_PGIDS=()
BG_LAST_PID=""
bg_launch() {
  local log="$1" rcf="$2"; shift 2
  set -m
  ( set +m; "$@" >"$log" 2>&1 </dev/null; echo "$?" >"$rcf" ) </dev/null &
  BG_LAST_PID=$!
  set +m
  BG_PGIDS+=("$BG_LAST_PID")
}
kill_group() {
  local pgid="$1"
  [[ -n "$pgid" ]] || return 0
  kill -TERM -- "-$pgid" 2>/dev/null || kill -TERM "$pgid" 2>/dev/null || true
}
gate_kill_all() {
  local pgid
  for pgid in "${BG_PGIDS[@]}"; do
    kill -0 "$pgid" 2>/dev/null && kill_group "$pgid"
  done
  return 0
}
trap 'gate_kill_all; rm -rf "$GATE_LOG_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 1. Fast static lints & structural wiring invariants (declared above in `static_checks_declare`).
#    Always run even for narrow diffs so git/trailer/ratchet invariants remain 100% enforced.
#    They are independent read-only scans (each writes only its own baseline, and only under an
#    explicit --write-baseline). They all run in ONE background process — `scripts/run-static-checks.ts`
#    (in-process `main()` per check + one shared `ts.createSourceFile` parse cache) — concurrently with
#    tsc / check-unwired / the fast suites below; per-check logs are replayed in declaration order.
#    Every check still runs unconditionally; a failure in any one still fails the gate, and the
#    runner's `static-firstfail` sentinel triggers fail-fast before the runner itself exits.
#    Trees that do not ship the runner (fixture mini-repos) fall back to one process per check.
STATIC_RUNNER=0
static_checks_launch() {
  STATIC_LABELS=()
  STATIC_SPECS=()
  static_checks_declare
  if [[ -f scripts/run-static-checks.ts ]]; then
    STATIC_RUNNER=1
    printf '%s\n' "${STATIC_SPECS[@]}" >"$GATE_LOG_DIR/static-specs.tsv"
    bg_launch "$GATE_LOG_DIR/static-runner.log" "$GATE_LOG_DIR/static-runner.rc" \
      node scripts/run-static-checks.ts --specs "$GATE_LOG_DIR/static-specs.tsv" --log-dir "$GATE_LOG_DIR"
    watch_check "static-runner" "static checks (single-process runner)" "$BG_LAST_PID" "$GATE_LOG_DIR/static-runner.rc"
    return 0
  fi
  local i
  local -a spec
  for i in "${!STATIC_SPECS[@]}"; do
    IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[$i]}"
    bg_launch "$GATE_LOG_DIR/static-$i.log" "$GATE_LOG_DIR/static-$i.rc" "${spec[@]:1}"
    watch_check "static-$i" "${STATIC_LABELS[$i]}" "$BG_LAST_PID" "$GATE_LOG_DIR/static-$i.rc"
  done
}
static_checks_report() {
  local i rc rcf static_failed=0
  for i in "${!STATIC_LABELS[@]}"; do
    rc="${CHK_RC[static-$i]:-}"
    rcf="$GATE_LOG_DIR/static-$i.rc"
    if [[ -z "$rc" ]]; then
      if [[ -s "$rcf" ]]; then rc="$(<"$rcf")"; else rc="ABORTED"; fi
    fi
    step "${STATIC_LABELS[$i]}"
    [[ -f "$GATE_LOG_DIR/static-$i.log" ]] && cat "$GATE_LOG_DIR/static-$i.log"
    if [[ "$rc" == "ABORTED" ]]; then
      echo "ABORTED (fail-fast): ${STATIC_LABELS[$i]} did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
      fail=1
      static_failed=1
    elif (( $(rc_num "$rc") != 0 )); then
      echo "FAILED: ${STATIC_LABELS[$i]}" >&2
      fail=1
      static_failed=1
    fi
  done
  if (( STATIC_RUNNER == 1 )); then
    local runner_rc="${CHK_RC[static-runner]:-ABORTED}"
    step "static checks runner (single process, shared parse cache)"
    cat "$GATE_LOG_DIR/static-runner.log" 2>/dev/null
    if [[ "$runner_rc" != "0" ]] && (( static_failed == 0 )); then
      echo "FAILED: scripts/run-static-checks.ts exited ${runner_rc} without a per-check failure (runner error)" >&2
      fail=1
    fi
  fi
}

# The SSR/client bundle must exist before anything runs in parallel: check-prod-deps scans
# build/server/** and UI suites would otherwise race their own lazy `npm run build`s into build/.
# Scoped (narrow) runs only prebuild when a scoped suite actually consumes the bundle; narrow
# non-code diffs (FAST_TEST_MODE=skip) and `--preflight` never run `vite build`.
scoped_needs_build() {
  local tf
  for tf in "${SCOPED_TEST_FILES[@]}"; do
    case "$tf" in tests/ux-*|tests/ui-*|tests/e2e-*) return 0;; esac
    if grep -Eq "build/(server|client)|npm run build|['\"]build['\"]" "$tf" 2>/dev/null; then return 0; fi
  done
  return 1
}
if [[ "$FAST_TEST_MODE" == "full" ]] || { [[ "$FAST_TEST_MODE" == "scoped" ]] && scoped_needs_build; }; then
  NEED_PREBUILD=1
else
  NEED_PREBUILD=0
fi
if (( NEED_PREBUILD == 1 )) && [[ -f package.json && -x node_modules/.bin/vite ]] \
  && [[ ! -f build/server/server.js || ! -d build/client ]]; then
  step "prebuild (build/ missing)"
  if npm run build >"$GATE_LOG_DIR/build.log" 2>&1; then
    echo "PASS: npm run build"
  else
    tail -20 "$GATE_LOG_DIR/build.log"
    echo "WARN: npm run build failed; UI suites will report it" >&2
  fi
fi

step "dispatch funnel wiring invariant"
if grep -q 'evaluateDispatchStop(' src/server/execution.ts \
   && grep -q 'planMultiTrialExpansion(' src/server/execution.ts; then
  echo "PASS: dispatch funnel wiring present in src/server/execution.ts"
else
  echo "FAILED: dispatch funnel wiring invariant missing from src/server/execution.ts" >&2
  fail=1
fi

step "confirmation-consistency wiring invariant"
if grep -q "invariant.confirmation_evidence" src/server/store.ts \
   && grep -q 'findings_confirmation_evidence_insert' src/server/store.ts \
   && grep -q 'enforceConfirmationEvidence(' src/server/store.ts; then
  echo "PASS: confirmation-consistency wiring present in src/server/store.ts"
else
  echo "FAILED: confirmation-consistency wiring invariant missing from src/server/store.ts" >&2
  fail=1
fi

# 2. Run typecheck (seeded incremental `tsc`), unwired-export ratchet (`check-unwired.ts`),
#    and fast behavioral suites in parallel (alongside the static checks above) according to the
#    resolved scope plan (stays <60s; never runs Playwright/Docker/dogfood).
TSC_CACHE_DIR="${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}"
TSC_CACHE_FILE="${KOVO_TSC_CACHE_FILE:-${TSC_CACHE_DIR}/main.tsbuildinfo}"
TSC_LOCAL_BUILDINFO="${ROOT}/.kovo/tsc.tsbuildinfo"
TSC_INCREMENTAL="${KOVO_TSC_INCREMENTAL:-1}"
TSC_SEEDED=0

run_typecheck_incremental() {
  if [[ "$TSC_INCREMENTAL" == "0" ]]; then
    npm run check
    return $?
  fi

  mkdir -p "${ROOT}/.kovo"

  # Validate any existing local .tsbuildinfo and seed from host cache when absent or older.
  # Rebases symlinked node_modules/ relative prefixes in `fileNames` so cross-worktree seeds
  # achieve full incremental cache reuse even when worktrees sit at different directory depths.
  if [[ -f "$TSC_CACHE_FILE" ]] && [[ ! -f "$TSC_LOCAL_BUILDINFO" || "$TSC_CACHE_FILE" -nt "$TSC_LOCAL_BUILDINFO" ]]; then
    node - "$ROOT" "$TSC_CACHE_FILE" "$TSC_LOCAL_BUILDINFO" <<'EOF' 2>/dev/null || rm -f "$TSC_LOCAL_BUILDINFO"
const fs = require('node:fs');
const path = require('node:path');

const [rootDir, seedFile, localFile] = process.argv.slice(2);
const raw = fs.readFileSync(seedFile, 'utf8');
const data = JSON.parse(raw);
if (!data || typeof data !== 'object' || !Array.isArray(data.fileNames)) {
  process.exit(1);
}

const localDir = path.dirname(localFile);
const toPosix = (p) => p.split(path.sep).join('/');
const nmPath = path.join(rootDir, 'node_modules');
const wnmPath = path.join(rootDir, 'worker', 'node_modules');
const nmRel = fs.existsSync(nmPath) ? toPosix(path.relative(localDir, fs.realpathSync(nmPath))) : null;
const wnmRel = fs.existsSync(wnmPath) ? toPosix(path.relative(localDir, fs.realpathSync(wnmPath))) : null;

if (nmRel || wnmRel) {
  data.fileNames = data.fileNames.map((entry) => {
    if (typeof entry !== 'string') return entry;
    if (wnmRel) {
      const wm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)worker\/node_modules(\/.*)$/);
      if (wm) return `${wnmRel}${wm[1]}`;
    }
    if (nmRel) {
      const nm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)node_modules(\/.*)$/);
      if (nm) return `${nmRel}${nm[1]}`;
    }
    return entry;
  });
}

const tmpFile = `${localFile}.tmp.${process.pid}`;
fs.writeFileSync(tmpFile, JSON.stringify(data));
fs.renameSync(tmpFile, localFile);
EOF
  elif [[ -f "$TSC_LOCAL_BUILDINFO" ]]; then
    # Discard corrupt local buildinfo before running tsc so it rebuilds cleanly.
    node -e '
      const fs = require("node:fs");
      const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      if (!d || typeof d !== "object" || !Array.isArray(d.fileNames)) process.exit(1);
    ' "$TSC_LOCAL_BUILDINFO" 2>/dev/null || rm -f "$TSC_LOCAL_BUILDINFO"
  fi

  local tsc_bin="${ROOT}/node_modules/.bin/tsc"
  if [[ -x "$tsc_bin" ]]; then
    "$tsc_bin" --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo
  else
    npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo
  fi
}

tsc_pid=""
unwired_pid=""
fast_pid=""
tsc_rc=0
unwired_rc=0
fast_rc=0
FAILFAST_GRACE_S="${KOVO_GATE_FAILFAST_GRACE_S:-8}"
FAILFAST_REASON=""
FAST_KILLED=0
declare -A CHK_RC=() CHK_PID=() CHK_RCFILE=() CHK_LABEL=()
CHK_KEYS=()
watch_check() {
  local key="$1" label="$2" pid="$3" rcf="$4"
  CHK_KEYS+=("$key")
  CHK_LABEL[$key]="$label"
  CHK_PID[$key]="$pid"
  CHK_RCFILE[$key]="$rcf"
}

# A synchronous wiring-invariant failure above is already a static failure: do not even start
# the fast suites (fail-fast), but still run every other static check so all issues are printed.
if (( fail != 0 )); then
  FAILFAST_REASON="wiring invariant"
fi

if (( RUN_TSC == 1 )); then
  if [[ "$TSC_INCREMENTAL" != "0" && -f "$TSC_CACHE_FILE" ]] && [[ ! -f "$TSC_LOCAL_BUILDINFO" || "$TSC_CACHE_FILE" -nt "$TSC_LOCAL_BUILDINFO" ]]; then
    TSC_SEEDED=1
  fi
  bg_launch "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc" run_typecheck_incremental
  tsc_pid=$BG_LAST_PID
  watch_check tsc "typecheck" "$tsc_pid" "$GATE_LOG_DIR/tsc.rc"
fi

if (( RUN_UNWIRED == 1 )); then
  bg_launch "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc" node scripts/check-unwired.ts
  unwired_pid=$BG_LAST_PID
  watch_check unwired "unwired-export ratchet" "$unwired_pid" "$GATE_LOG_DIR/unwired.rc"
fi

if [[ -n "$FAILFAST_REASON" && "$FAST_TEST_MODE" != "skip" ]]; then
  FAST_KILLED=1
elif [[ "$FAST_TEST_MODE" == "full" ]]; then
  bg_launch "$GATE_LOG_DIR/fast.log" "$GATE_LOG_DIR/fast.rc" \
    bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json
  fast_pid=$BG_LAST_PID
elif [[ "$FAST_TEST_MODE" == "scoped" && ${#SCOPED_TEST_FILES[@]} -gt 0 ]]; then
  scoped_flags=()
  for tf in "${SCOPED_TEST_FILES[@]}"; do
    scoped_flags+=(--file "$tf")
  done
  bg_launch "$GATE_LOG_DIR/fast.log" "$GATE_LOG_DIR/fast.rc" \
    bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json "${scoped_flags[@]}"
  fast_pid=$BG_LAST_PID
fi

# Static checks start after the fast suites so the longest (LPT-first) suites claim CPUs at t=0.
static_checks_launch

# Fail-fast supervisor: poll rc files; on the first static/tsc/unwired failure kill the fast-suite
# process group at once, give sibling checks FAILFAST_GRACE_S to report, then abort stragglers.
# Preflight has no suites to kill and waits for every check (complete feedback, <=15s).
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; echo "${t:0:${#t}-3}"; }
failfast_t0=""
[[ -n "$FAILFAST_REASON" ]] && failfast_t0="$(now_ms)"
while :; do
  pending=0
  for key in "${CHK_KEYS[@]}"; do
    [[ -n "${CHK_RC[$key]:-}" ]] && continue
    rcf="${CHK_RCFILE[$key]}"
    if [[ -s "$rcf" ]] || ! kill -0 "${CHK_PID[$key]}" 2>/dev/null; then
      wait "${CHK_PID[$key]}" 2>/dev/null
      if [[ -s "$rcf" ]]; then CHK_RC[$key]="$(<"$rcf")"; else CHK_RC[$key]="ABORTED"; fi
      if [[ "${CHK_RC[$key]}" != "0" && -z "$FAILFAST_REASON" ]]; then
        FAILFAST_REASON="${CHK_LABEL[$key]}"
        failfast_t0="$(now_ms)"
      fi
    else
      pending=1
    fi
  done
  if [[ -z "$FAILFAST_REASON" && -s "$GATE_LOG_DIR/static-firstfail" ]]; then
    FAILFAST_REASON="$(<"$GATE_LOG_DIR/static-firstfail")"
    failfast_t0="$(now_ms)"
  fi

  fast_alive=0
  if [[ -n "$fast_pid" && ! -s "$GATE_LOG_DIR/fast.rc" ]] && kill -0 "$fast_pid" 2>/dev/null; then
    fast_alive=1
  fi
  if [[ -n "$FAILFAST_REASON" && $fast_alive -eq 1 && $FAST_KILLED -eq 0 ]]; then
    echo "worker-gate: FAIL-FAST — '${FAILFAST_REASON}' failed; killing fast suites (pgid ${fast_pid})" >&2
    kill_group "$fast_pid"
    FAST_KILLED=1
    fast_alive=0
  fi

  if (( pending == 0 && fast_alive == 0 )); then
    break
  fi
  if (( pending == 1 && PREFLIGHT == 0 )) && [[ -n "$FAILFAST_REASON" ]] \
    && (( $(now_ms) - failfast_t0 >= FAILFAST_GRACE_S * 1000 )); then
    for key in "${CHK_KEYS[@]}"; do
      if [[ -z "${CHK_RC[$key]:-}" && ! -s "${CHK_RCFILE[$key]}" ]]; then
        kill_group "${CHK_PID[$key]}"
      fi
    done
    for key in "${CHK_KEYS[@]}"; do
      [[ -n "${CHK_RC[$key]:-}" ]] && continue
      wait "${CHK_PID[$key]}" 2>/dev/null
      if [[ -s "${CHK_RCFILE[$key]}" ]]; then CHK_RC[$key]="$(<"${CHK_RCFILE[$key]}")"; else CHK_RC[$key]="ABORTED"; fi
    done
    continue
  fi
  sleep 0.1
done

if [[ -n "$fast_pid" ]]; then
  wait "$fast_pid" 2>/dev/null
  if [[ -s "$GATE_LOG_DIR/fast.rc" ]]; then fast_rc="$(<"$GATE_LOG_DIR/fast.rc")"; else fast_rc=143; fi
fi
# Normalise rc strings: anything non-numeric (ABORTED) is a failure, never an arithmetic 0.
rc_num() { if [[ "$1" =~ ^[0-9]+$ ]]; then echo "$1"; else echo 125; fi; }
if [[ -n "$tsc_pid" ]]; then tsc_rc="$(rc_num "${CHK_RC[tsc]:-ABORTED}")"; fi
if [[ -n "$unwired_pid" ]]; then unwired_rc="$(rc_num "${CHK_RC[unwired]:-ABORTED}")"; fi
fast_rc="$(rc_num "$fast_rc")"

static_checks_report

step "typecheck"
if (( RUN_TSC == 0 )); then
  echo "typecheck: SKIPPED (narrow non-TS diff: ${CHANGED_FILE_COUNT} files)"
else
  cat "$GATE_LOG_DIR/tsc.log"
  if [[ "${CHK_RC[tsc]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): typecheck did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
  elif (( tsc_rc != 0 )); then
    echo "FAILED: typecheck (tsc --noEmit --incremental)" >&2
    fail=1
  else
    if [[ "$TSC_INCREMENTAL" != "0" ]]; then
      echo "PASS: typecheck (incremental${TSC_SEEDED:+, seeded=${TSC_SEEDED}})"
      # Atomically refresh host seed cache when running cleanly on main.
      if [[ -f "$TSC_LOCAL_BUILDINFO" && "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" == "main" ]]; then
        if [[ -z "$(git status --porcelain --untracked-files=no 2>/dev/null | head -1)" ]]; then
          if mkdir -p "$(dirname "$TSC_CACHE_FILE")" 2>/dev/null; then
            tmp_cache="${TSC_CACHE_FILE}.tmp.$$"
            if cp "$TSC_LOCAL_BUILDINFO" "$tmp_cache" 2>/dev/null && mv -f "$tmp_cache" "$TSC_CACHE_FILE" 2>/dev/null; then
              :
            else
              rm -f "$tmp_cache" 2>/dev/null || true
            fi
          fi
        fi
      fi
    else
      echo "PASS: typecheck"
    fi
  fi
fi

step "unwired-export / cycle / doc-citation ratchet"
if (( RUN_UNWIRED == 0 )); then
  echo "unwired-export ratchet: SKIPPED (narrow diff does not touch src/, scripts/, worker/, or ARCHITECTURE.md)"
else
  cat "$GATE_LOG_DIR/unwired.log"
  if [[ "${CHK_RC[unwired]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): unwired-export ratchet did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
  elif (( unwired_rc != 0 )); then
    echo "FAILED: unwired-export ratchet (node scripts/check-unwired.ts)" >&2
    fail=1
  fi
fi

step "fast behavioral suites + quarantine/orphan gate"
if (( PREFLIGHT == 1 )); then
  echo "fast-tests: SKIPPED (--preflight; merge-stream.sh runs them on the merged tree)"
elif [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (narrow non-code diff)"
elif (( FAST_KILLED == 1 )); then
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && tail -5 "$GATE_LOG_DIR/fast.log"
  echo "fast-tests: KILLED (fail-fast after '${FAILFAST_REASON}' failed; fix the static failure and re-run)" >&2
  fail=1
else
  cat "$GATE_LOG_DIR/fast.log"
  if (( fast_rc != 0 )); then
    echo "FAILED: fast behavioral suites / quarantine / orphan check" >&2
    fail=1
  fi
fi

if (( ${#SLICE_ARGS[@]} > 0 && fail != 0 )); then
  step "targeted slice"
  echo "skipped (fail-fast: gate already failed)"
elif (( ${#SLICE_ARGS[@]} > 0 )); then
  run "targeted slice" bash scripts/bench-slice.sh "${SLICE_ARGS[@]}"
else
  step "targeted slice"
  echo "skipped (pass --app <app> [--class <class>] to include it)"
fi

if (( FULL == 1 && fail != 0 )); then
  step "full release gate"
  echo "skipped (fail-fast: gate already failed)"
elif (( FULL == 1 )); then
  step "full release gate"
  if newgrp docker -c "cd '$ROOT' && bash docs/reverify-v5.sh --full"; then :; else
    # newgrp may be unavailable; fall back only if docker is already accessible.
    if bash docs/reverify-v5.sh --full; then :; else echo "FAILED: full gate" >&2; fail=1; fi
  fi
fi

gate_elapsed=$(( $(date +%s) - gate_t0 ))
if (( PREFLIGHT == 1 )); then
  printf '\nworker-gate: PREFLIGHT %s (%ss; not a merge gate — merge-stream.sh runs the full gate)\n' \
    "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
else
  printf '\nworker-gate: %s (%ss)\n' "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
fi
exit "$fail"
