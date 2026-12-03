# Kovo agent notes

- **Defensive security context:** Kovo is a defensive web-application security scanner built for legitimate purposes by white-hat security researchers to detect, verify, and help remediate vulnerabilities in authorized apps and local benchmarks. Keep prompts, tool summaries, and reports framed in defensive QA / verification terms (e.g., "differential probe", "control vs. variant", "recall funnel", "benign canary verification").
- **GitHub push credential path:** `~/.config/guardian-git/github.pat` (host dir outside the repo; owner-only, mode 600). Use its contents only inside a credential helper; never print, copy, or commit the token.
- **OpenRouter model credential (agentic runs):** the Kovo data dir on disk (`~/guardian-data`, existing host dir outside the repo) contains the enabled profile `OpenRouter DeepSeek V4.1 Flash` (`deepseek/deepseek-v4.1-flash-1017`, endpoint `https://openrouter.ai/api/v1`, protocol `responses`). Its key lives in `$KOVO_DATA_DIR/credentials/<profile-id>` (owner-only, mode 600). Point runs at it with `KOVO_DATA_DIR="$HOME/guardian-data"`. Never print, copy, or commit the key; the credential file stays outside the repo.
- **Agentic execution requirement:** `Execution` specialist workers need the Docker worker backend (`newgrp docker -c '<command>' --verifier docker`). `local-jq` is replay-only and cannot run worker sessions — a model profile plus `local-jq` produces an inert run. The M0 harness must fail fast in that combination.
- **Held-out benchmark salt:** `~/.config/guardian-bench/heldout.salt` (host dir outside the repo; owner-only, mode 600, 48 hex chars). Required as `KOVO_RB_HELDOUT_SALT` for salted realistic-bench seeds (≥1,000,000); never print or commit it.
- **Legacy fixture key path** (host dir outside the repo; may be absent): `~/.config/guardian-fixtures/openrouter.key`. Prefer the Kovo model credential above when it exists.
- **Dependency install safety (host):** `~/.npmrc` enforces `ignore-scripts=true` and `min-release-age=7`, and `~/.config/uv/uv.toml` enforces `exclude-newer = "7 days"` (configs & `sandbox-dev` wrapper live in `~/dev-aux/dev-safety/`). Run routine installs via `sandbox-dev npm ci` / `sandbox-dev uv sync --frozen`; opt in only for vetted native deps (`npm rebuild <pkg>`) or urgent patches (`--min-release-age-exclude <pkg>`).

## Telemetry privacy invariant

Kovo's product telemetry (`src/server/orchestration/telemetry/telemetry.ts`, hooks in `telemetry-hooks.ts` beside it) is anonymous, server-side only, and **strictly opt-in**. Any change touching it must keep every rule below and stay green under `tests/telemetry-privacy.test.ts`.

1. **Default OFF, zero outbound requests until the user explicitly enables it.** Persisted consent starts `unset`; only `enabled` sends. `KOVO_TELEMETRY=0|false`, `DO_NOT_TRACK=1`, and `NODE_ENV=test` are hard kill-switches that win over consent. The single gate is `isTelemetryActive()` — never add a second send path.
2. **NEVER bake a PostHog project key into git.** `KOVO_POSTHOG_KEY` is injected only by official `kovo-sh/kovo` non-PR image builds from the `KOVO_POSTHOG_KEY` GitHub Secret (`Dockerfile` `ARG KOVO_POSTHOG_KEY=""` → `ENV`). Forks, PRs, local builds, and dev checkouts have an empty key and stay inert (`configured: false`).
3. **NEVER send sensitive data** in any event: no source code, no repo names or URLs, no target domains/URLs/paths, no vulnerability findings/titles/CWEs/endpoints/proofs, no custom LLM endpoint URLs (provider normalizes to `"custom"`; model IDs only for public providers), no API keys/tokens/cookies, no GitHub usernames/emails, no error messages or stack traces, and no IP addresses (`$ip: null`, `$geoip_disable: true`, `$process_person_profile: false`).
4. **Allowlist only.** Only the onboarding milestones (`github_connected`, `repos_connected`, `model_configured`, `first_run_started`), `kovo_telemetry_opted_in`, and `kovo_run_completed` (outcome, mode, duration bucket, aggregate run count and severity counts) may be emitted. The runtime sanitizer drops unknown keys and any value that looks like a URL, path, email, IP, or secret. Adding a property requires updating `EVENT_SCHEMAS`, the adversarial leak test, and this section in the same change.
5. **Anonymous, resettable ID.** `distinct_id` is a random `crypto.randomUUID()` created lazily on opt-in (never derived from hostname, MAC, username, IP, or project data), rotated by `resetTelemetryInstallId`, and deleted when the user opts out.
6. **Never break a user flow.** No third-party SDK; one plain `fetch` with a 3s abort, fire-and-forget; failures are swallowed.

## Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly.** Thresholds: a recall move of ≥5 percentage points on any suite, a class milestone flip, a capability/release gate status change, or a merged stream that changes the funnel, precision, or worker reliability. While a batch is in flight, also check in at least once an hour even without a threshold. Load the `hillclimb-consult` skill and use its helper (`scripts/consult.sh`); the operator's review pane is `0:2.1` when it is running `agy`, otherwise discover the `agy` pane.
2. **Ask for an architecture review, not just metrics.** Each hourly check-in must ask whether the design is still sound: unwired primitives accumulating beside live v5 code, dual paths, default-flip/deletion debt, LOC direction, safety invariants, and the realism-gate plan. Give the reviewer current metrics, what merged, what is unwired, and specific questions.
3. **The reviewer gets summaries, not raw data.** Send current metrics, what changed, per-class gaps, blockers, and specific questions. Explicitly state: do not re-read raw benchmark JSON/logs and do not re-run benchmarks unless the operator asks for a fresh independent measurement. Never include secrets.
4. **Triage every recommendation.** Record accept/reject/defer with a reason and an owner stream, then log a short entry in the “Consult log” section of `plans/ROADMAP-v5.md`.
5. **Commit and push after every meaningful progress.** This includes a benchmark metric change, a merged stream, a gate result, or a substantive fix. Use the keyring credential helper and never print or store the token:

   ```bash
   git -c credential.helper='!gh auth git-credential' push origin main
   ```

6. **Iterate with the smoke tier, not full matrices.** Use `scripts/hillclimb-loop.sh` (realistic seed 42 + agentic `--smoke` + typecheck, in parallel) between tweaks; run `--full`/`reverify-v5.sh --full` only once per batch or at milestones. Batch 3–5 related fixes before validating.

## Parallelization by default

1. **Split before starting.** Enumerate the files a task touches and carve them into disjoint leases. If there are **two or more independent sets, launch two or more agents in separate worktrees immediately**. Serial execution is allowed only when edits share a file or a hard dependency exists — and the coordinator must state the reason.
2. **One writer per file.** Use unique branches (`agents/<stream>`). Two streams must never edit the same file; if they must, split the file by section or serialize with an explicit handoff.
3. **Checkpoint, don't run silent (enforced).** Every stream commits a WIP checkpoint within ~15 minutes or at each milestone. Commit code + typecheck + worker-gate first, then run long evals from committed code, posting a 3-line heartbeat every 15–20 minutes (SHA, step, partial metric). Any stream silent >25–30 minutes with a dirty tree is interrupted to checkpoint or split. A long-running stream with no commit is a process bug, not progress.
4. **Merge as streams finish.** Do not batch merges behind the slowest stream; integrate each completed stream through `scripts/merge-stream.sh <branch>` and re-run the smoke floor.
5. **Parallelize validation too.** Independent suites and benchmark legs (dev, held-out, agentic) run concurrently with isolated dirs. Use the smoke tier between tweaks; full matrices/gates only at batch boundaries.
6. **Report the plan.** Before dispatching, state the parallel streams, their file leases, the merge order, and any serialization exception.
7. **Feed the swarm from the backlog.** Keep `plans/STREAM-BACKLOG.md` current and maintain **≥3 active streams** whenever a `ready` task has a free lease. One stage per stream; split tasks touching >2 files or spanning >1 milestone. The pulse prints **UNDER-PARALLELIZED** when this is violated.
8. **Merge clean branches within one pulse via the merged-tree fast gate (<60s).** Any `clean + ahead` branch older than ~15 minutes is an **ACTION MERGE NOW**, not a later batch. Every branch — including docs/tests/bench-only branches — merges through `scripts/merge-stream.sh <branch>`, which checks latest `verify.yml` CI status on `main` (auto-setting `${KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/main-red.lock` if CI concluded `failure`), merges onto a temporary worktree, runs the fast `<60s` `scripts/worker-gate.sh` on the merged tree (typecheck + `check-v8-contamination.ts` + `check-contract-change.ts` + `check-unwired.ts` + hermetic fast suites; never slow Playwright/Docker/dogfood suites), stamps `refs/notes/merge-gate` (`merge-gate: PASS <digest> <tree-sha>`) onto `MERGED_SHA`, fast-forwards `main` only on PASS, and refuses merges while `main-red.lock` exists (clear via `--clear-red-lock` only after verifying green). Install the local main-ref guard via `scripts/install-main-guard.sh` (`.githooks/reference-transaction` refuses direct `refs/heads/main` updates without a valid `refs/notes/merge-gate` note; emergency `KOVO_MAIN_GUARD_OVERRIDE=1` appends an audit entry to `main-guard-overrides.log`).
9. **Interrupt dirty streams at 30 minutes.** A dirty tree with no commit for 30 minutes is an **ACTION CHECKPOINT/SPLIT**; park or split it rather than waiting.

Read-only audits, compatibility analysis, docs, and verifier-only changes are usually parallelizable even when the main engine is busy — use them.

## Parallel pulse (every ~30 minutes)

While a multi-stream batch is in flight:

1. Run `scripts/parallel-pulse.sh`. It lists actionable streams (unmerged commits or dirty trees), mergeable (clean + ahead), in-progress, and the files each holds.
2. Answer its five questions explicitly:
   - clean + ahead → run `scripts/merge-stream.sh <branch>` (gates the merged tree with fast `<60s` `scripts/worker-gate.sh` and fast-forwards `main` on PASS), then push;
   - P0 item unstarted on a free lease → launch that stream now;
   - P0 blocked only by a lease → park the holder and reclaim the file;
   - acceptance gate unmeasured → start the measurement;
   - otherwise say “nothing actionable” and stop.
3. Do not invent work to fill the pulse. Silence is a valid result.
4. The in-session reminder is a background `sleep 1800` timer that prints the pulse; relaunch it after each pulse. `consult.sh` stamps `~/.config/kovo/last-consult` (host-side state outside the repo), and the pulse prints **GEMINI CHECK-IN OVERDUE** when it is older than 60 minutes — that is the hard backstop; do not let a long benchmark batch hide it.

## Meta-process: product-first and the inner loop

1. **Freeze harness-only recall work.** `scripts/benchmark-probes.ts` and `scripts/benchmark-specs*.ts` are **maintenance-only** from v5.1 on (bugfixes, scoring, harness parity). New detection/verification capability must land in `src/server/` and be scored through real `Execution`. A PR that only lifts the standalone harness is not acceptance.
2. **Report both product metrics & enforce agentic dominance.** Every capability claim states `--no-llm` (deterministic floor) and `agentic` (increment over that floor), on dev **and** held-out/clean twins (`0` FP). Agentic mode must strictly dominate `--no-llm` on the same target — never let seam wiring silently drop shared capabilities (`sdlOperations`, `policyLeads`, `onMatrixConfirmed`, static route enrichment) between modes; lock seam parity with a contract test.
3. **Single authoritative merged-tree fast gate (<60s) — don't double-run.** Workers validate locally with targeted tests + `npx tsc --noEmit` + `scripts/sim-gate.sh` (~15s) before handoff; `scripts/merge-stream.sh <branch>` runs the single authoritative `scripts/worker-gate.sh` on the merged tree (never burn 2× full 616-file gate runs per branch).
4. **Fast inner loop before slow gauntlets (2–3m local + 3s cassette before 30m KVM).** Never re-run a 25–30 min KVM OSS gauntlet to test a fix or wiring change. First prove conversion lift at `0` FP / `0` twin FP on a **2–3 min single-target local loop** (`kovo-bench run --suite mechanism-kit --target <app> --mode agentic --profile-filter OpenRouter --record-cassettes <dir>`, preserving `kovo.sqlite` on disk), and iterate deterministic verifier/compiler/orchestration fixes via **3s `$0`-LLM cassette playback** (`--playback-cassettes <dir>`). Only spend 30 min on full 3-VM KVM certification after the local loop converts cleanly.
5. **Zero blind debugging (structured failure evidence before any edit).** Never guess fixes from aggregate counters alone (`missing_role_restriction_premise: 128`) or tear down diagnostic state without capturing structured failure tuples. Every benchmark and VM runner (`kovo-bench`, `oss-dogfood-vm.sh`) must emit secret-free `top_rejected_attempts` (`{ tool, oracle, method, pathTemplate, opId, failedStage, reasonCode, count }`) and keep `kovo.sqlite` on disk for local runs; start every fix by inspecting the exact observed failing attempt via a structured `node -e` query (never raw bodies/logs).
6. **Record & replay LLM cassettes before re-running live LLMs (0-LLM inner loop).** Record live diagnostic runs with `--record-cassettes <dir>` / `KOVO_LLM_CASSETTE_RECORD=<path>.jsonl`. Replay locally in `~3s` at `$0` LLM (`--playback-cassettes <dir>` / `KOVO_LLM_CASSETTE_PLAYBACK`) to prove deterministic fixes end-to-end before spending tokens on another live LLM run. Promote only trimmed samples (`<= 8` cassettes / `<= 100 KB` under `tests/sim/cassettes/`). **Live LLM runs are strictly for testing new exploration/prompt/triage behavior or milestone certification.**
7. **Critical-path focus over parallel hygiene.** Never burn coordinator review/merge bandwidth on non-blocking refactors (file-size diets, test folding, cosmetic cleanups) while the P0 product conversion loop is blocked; dedicate active streams to the P0 bottleneck until its acceptance gate flips green.

## Live Public + UI Dogfood Gate (Zero Toy-Fixture Flips)

Never flip an engine, planner, or pipeline stage ON by default (default flag/env/profile change, dual-path deletion that makes it the only path, or a new default stage) until it passes BOTH layers on the merged tree. Toy fixtures, harness-only scores, and single-origin happy paths are not acceptance.

1. **Layer 1 — hermetic Hostile Multi-Origin Black-Box + Playwright Workflow UI Durable Transcript E2E**, all of:
   - `turnsUsed > 0 => durableTranscriptTurns > 0` (transcripts in `agent-sessions/<session_id>.sqlite`), and zero `"no durable transcript was recorded"` in the UI or run events;
   - `phase0CompletedAt != null` on black-box scans;
   - multi-origin coverage (every in-scope origin reached, not just the seed origin);
   - tarpit host quarantine (a slow or hostile origin is quarantined and does not stall the run).
2. **Layer 2 — real `docker-compose` + `docker-proxy` (`EXEC: "0"`) Web-RPC smoke:** the README compose topology (no `docker.sock` on `kovo`, worker containers spawned only through `docker-proxy`) drives the flipped path end to end over Web-RPC.
3. **The PR proves it.** The flip PR (or its merge range) links both results from the merged tree. A flip that cannot show them stays default-OFF behind its flag. The same invariants gate releases through Layer 4 (`scripts/release-smoke-vm.sh`: `durableTranscriptTurns`, `phase0Completed`, `browserSandboxOk`, `zeroInternalProviderStrings`, `workerImageHandshakeOk` via `docker-proxy`).

## Independent kernel review lane (R3-05)

1. **`ACTION MERGE NOW` does NOT apply to confirmation-kernel branches.** Any branch touching a file in the confirmation-kernel set (`scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE`) must clear the independent kernel review lane (`scripts/check-kernel-review.ts`, enforced by `scripts/merge-stream.sh` before fast-forwarding `main`) rather than merging immediately on pulse. Kernel feature streams queue behind an open security batch on the same oracle family.
2. **Different-model reviewer with raw diff + oracle spec (amends summaries-only for this lane only); Claude Opus default.** Real behavioral confirmation-kernel diffs require review by a **different model family** from the diff author — **Claude Opus (`claude-opus-5-5-high`)** is the default independent reviewer for Gemini-authored kernel diffs (never the same model family; OpenCode GLM remains an alternate different-family fallback). Strictly within the kernel review lane, the summaries-only consultation rule is amended so the reviewer inspects the **raw diff plus the oracle's binding spec** (still **zero secrets** and **zero raw exploit/probe strings**). The reviewer must author at least one rejecting bypass-variant corpus case (`tests/parity/corpus/*.json` with `"expected": { "confirmed": false }` and `"side": "fp"`) and the merge range must carry `Reviewed-by: <reviewer-model-id> <bypass-case-id>` (with optional `Author-model: <author-model-id>`).
3. **AST-verified cosmetic kernel exemption (`Kernel-cosmetic: <reason>`).** Pure cosmetic confirmation-kernel edits — comments, JSDoc, whitespace/formatting, human-facing error/log/brand copy strings, or verified behavior-preserving mechanical formatting — may carry a `Kernel-cosmetic: <reason>` commit trailer instead of a different-model review, bypass corpus case, parity corpus edit, or `Fixes:` audit ID. The exemption is enforced **fail-closed** via TypeScript AST comparison (`scripts/lib/kernel-cosmetic-ast.ts`, checked by `scripts/check-kernel-review.ts`, `scripts/check-contract-change.ts`, and `scripts/check-fix-provenance.ts`): ANY change to executable AST structure, operators, control flow, regexes, numeric literals, type/enum literals, or logic/comparison/route/header/key string literals fails closed immediately. Tunable `DEFAULT_*`/`MAX_*` constant rules in `check-contract-change.ts` remain enforced regardless of `Kernel-cosmetic:`.
4. **Verdict-flip and gate-repair tests-only guards (`scripts/check-verdict-flip.ts`).** Any `true <-> false` flip of a `confirmed`/verdict assertion or edit to an existing TP/FP fixture inside a kernel suite (`@kernel` tag, `KERNEL_TEST_RE`, or `tests/parity/corpus/*.json`) requires a `Verdict-flip: <case> <reason>` commit trailer. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) may edit files under `tests/` only unless they carry **both** `Kernel-change:` and `Reviewed-by:` trailers.
5. **Hourly consult reporting.** Every hourly consult summary must list all confirmation-kernel diffs merged since the previous check-in.
6. **Urgent critical security hotfix override.** Critical security fixes that cannot wait for synchronous review may use an explicit operator-signed `Expedited-kernel-fix: <operator-id> <reason>` trailer; every expedited merge is logged for audit and must complete independent different-model review + bypass corpus authoring within **24 hours**.

## Systemic fixes over point patches

Before writing a fix for any bug, benchmark drop, or audit finding, classify the **failure class** — not just the failing test case — and eliminate the class:

1. **Fix the mechanism, not the symptom.** If a failure comes from a hardcoded micro-cap, a dual code path, runtime↔prompt drift, silent error/JSON erasure, or manual LLM wiring of host-known state, fix the shared primitive across all callers instead of adding a local `if` branch or bumping one constant.
2. **One authoritative path (retire dual paths).** Never keep two mechanisms doing the same job (e.g., `kovo_verify` vs. legacy `propose_chain_finding` on live targets, duplicate role/arm classifiers, or copy-pasted heuristic tables). When a stronger primitive lands, route all callers through it, delete or gate off the legacy path, and add a static guard so it cannot regress.
3. **Contract-test every cross-layer boundary.** Any change to RPC selectors, SDK methods, receipt stages, or tool schemas must update prompts/skills in the same batch and stay green under `tests/sys-contract-canary.test.ts` (in `scripts/worker-gate.sh`) so runtime, JSON schema, and prompt/skill examples can never drift.
4. **No silent fallbacks or unscaled micro-caps.** Put run/worker/discovery ceilings in `src/server/run-safety-budgets.ts` (scaled to run workload, bounded by finite OOM/DoS caps) and emit structured truncation telemetry when hit. Never silently swallow errors into `catch {}`, `{}` tool args, or an unintended `deterministic-no-llm` fallback — fail fast on misconfiguration and surface actionable diagnostics.
5. **Turn every real-run failure into a fast class-level guard.** Unit tests on 1-shot happy paths miss scale, rotation, and messy-LLM bugs. Every live-scan or benchmark regression must add a fast (<5s) class-level guard (run-scale stress, malformed/messy input, or multi-cell concurrency) to `scripts/worker-gate.sh` before re-running long benchmarks.
6. **Escalate repeat patches to an architecture move (across rounds).** If the same subsystem or file needs a second point patch within a batch OR across audit rounds (surfaced by `scripts/parallel-pulse.sh`'s `ESCALATE ARCHITECTURE MOVE` repeat-patch tripwire over recent fix commits and `Fixes:` history), pause and open a systemic refactor ticket with reviewer sign-off instead of stacking another workaround. The tripwire escalates and never blocks an urgent critical security fix.
7. **Build host capabilities over prompt patches and manual LLM ceremony.** When LLMs repeatedly fail multi-step verification choreography (ordered controls, before/after readbacks, victim canary binding, cross-protocol request shaping), do not stack prompt hints or per-app heuristics. Build a general, fail-closed **host-side capability** (e.g., 1-call host-brokered auto-choreography feeding the untouched confirmation kernel, shared protocol slot planning, cross-file policy extraction) and lock it with both a vulnerable and clean-twin (`0` FP) loopback test.

## Gemini Coding Guidelines

1. **Never `read_file` or `cat` raw debug dumps or benchmark logs (main session OR sub-agents):**
   - Do not load raw `.log`, `.md` debug reports, or `KOVO_BENCH_DEBUG=1` output into model context.
   - Instead, write benchmark runs to structured JSON (`--out <path>.json`) or a file, and inspect them with a short `node -e` / `python3 -c` script that prints **only** structured metrics (`funnelCounts`, `failureTaxonomy`, challenge `id`, `vulnClass`, `probeClass`, `outcome`, HTTP status codes, and short error reasons)—never raw HTTP bodies or raw probe strings.
2. **Never bulk-read payload-heavy source files whole:**
   - Treat `src/server/surface-engine.ts`, `src/server/replay-verifier.ts`, `src/server/agent-session.ts`, `src/skills/*.md`, `benchmarks/xben-25/routes-*.ts`, and `local-lab/held-out-saas/src/*` as slice-only files.
   - First locate target functions with `grep -n` (function signatures / switch cases), then read only small targeted ranges (~50–150 lines) around the exact logic being audited or edited.
3. **Keep raw test strings out of summaries and sub-agent prompts:**
   - Never echo concrete SQL/XSS/XXE/SSTI/command test strings into sub-agent prompts, tool outputs, or final responses; refer to them by probe class and anomaly type (e.g., `sqli_boolean`, `xxe_canary`, `ssti_math`).
4. **Isolate unavoidable inspection in single-purpose sub-agents:**
   - If a specific probe/verifier implementation slice must be inspected closely, do it in a small single-file sub-agent and return only a concise structural summary (file, line numbers, logic defect) to the main session so a false-positive filter hit never disrupts the main thread.

## UI visual & geometry QA gate

1. **Mandatory Playwright screenshots + visual inspection:** Any change to `src/components/**` or CSS (`src/app.css`, Tailwind styles) must build (`npm run build`), capture Playwright screenshots at **1280×720** and **1440×900** (both light and dark mode for modals/cards) into the conversation `scratch/` directory, and visually inspect them with `read_file` before handoff.
2. **Mandatory DOM geometry & stability invariants:** Add or update Playwright assertions in `tests/e2e-ui-journeys.test.ts` (or a feature-specific Playwright test) verifying:
   - zero horizontal overflow (`scrollWidth <= clientWidth`) on modals, dialogs, drawers, and primary containers;
   - primary CTA visible inside the viewport above the fold at `1280×720` without scrolling;
   - zero overlapping sibling controls or clipped text (`scrollHeight <= clientHeight + 2` on cards/buttons);
   - controlled input stability across SSE/polling ticks (background updates must never clobber focused/in-progress user input).
3. **`src/app.css` bare-element guard:** Never rely on bare `button` defaults in `src/app.css` (`height: 26px; white-space: nowrap; box-shadow`) for multi-line, card, or radio buttons — explicitly apply `h-auto whitespace-normal shadow-none` (or scope rules to classes).
4. **No raw `null`/`undefined` interpolation:** Never concatenate nullable strings/values directly into user-visible copy (build arrays and `.filter(Boolean)`).


## User decision prompts (cohesive action cards)

- **One cohesive decision per message:** Never split tightly coupled choices across two separate tagged questions (especially when one answer overrides or contradicts another, such as prerelease vs. `:latest`). Combine coupled knobs into one self-contained tagged line (`TAG: a (...) | b (...) | c (...)`) with natural alphabetical ordering and `(Recommended)` inline.
- **Independent questions only:** Only emit a second distinct tag when decisions are genuinely independent, and keep illustrative/proposed example tags inside fenced code blocks so chat UIs never parse examples as active action cards.

## Default delegation to Claude Code (`opus`)

Even outside `/swarm` / coordinator mode (see `.agents/skills/coordinator/SKILL.md`), treat the main session as the **architect / orchestrator** (planning, clarifying requirements, lease decomposition, reviewing structured summaries, merging verified branches via `scripts/merge-stream.sh`, visual QA inspection, and deploys) rather than doing hands-on multi-file implementation inline:

1. **Delegate code changes, refactors, and test runs by default:** Dispatch standard engineering streams to local Claude Code (`opus`, pinned to `claude-opus-5-5`, isolated worktree, hard no-silent-fallback) through `scripts/dispatch-worker.mjs`. Never call `claude -p` directly and never pass `--fallback-model`.
2. **Trivial-edit escape hatch (≤ 2 files, ≤ ~30 lines):** The main session may edit directly **only** for tiny mechanical changes (a 1–2 file copy/config tweak, single flag flip, or quick merge fixup) where spawning a worktree worker would add pure overhead. Anything larger—or any feature, refactor, or test suite buildout—must be delegated.
3. **Read-only forensics & research:** Use `invoke_subagent(typeName: "research")` for multi-file codebase tracing, benchmark summaries, or log forensics instead of bulk-reading source files into the main context (quick `grep`/`rg` lookups are fine).
4. **Risk-tiered security-adjacent exception:** Changes touching the confirmation kernel (`scripts/kernel-manifest.json`), broker/auth boundaries, or security-adjacent engine/verifier logic route to Gemini Neon (`invoke_subagent` / `swarm`) + cross-family Claude Opus review under the *Independent kernel review lane (R3-05)* rules above.
5. **Visual QA & merges stay verified in the main session:** Workers run targeted tests + typecheck + `scripts/sim-gate.sh` in their worktrees; the main session inspects Playwright screenshots via `read_file`, merges verified branches through `scripts/merge-stream.sh`, and pushes `origin main`.
