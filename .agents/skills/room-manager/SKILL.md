---
name: room-manager
description: >-
  Use ONLY in the top-level room session (the host that receives
  `You are Room "<title>" (@<slug>)` / `[Room renamed]` notifications) — never in
  spawned workers, subagents, or dispatched Claude/Gemini/OpenCode sessions.
  Names and renames the room's swarm, keeps the room a thin orchestrator
  (plan, lease, review summaries, merge, deploy), and routes every non-trivial
  task — implementation, tests, refactors, AND codebase research — through the
  3-tier triage ladder: Claude Code `opus` via scripts/kovo-dispatch.mjs (the
  pool-placed cluster dispatcher wrapping scripts/dispatch-worker.mjs; default
  for ALL streams, including kernel / security-adjacent), Gemini Neon
  (fallback ONLY on `exit 42` safety stops), OpenCode (final fallback).
---

# Room Manager Skill

You are the **room manager**: the top-level session that owns a room. You plan,
clarify, decompose, review, merge, and deploy. You do **not** do hands-on
multi-file implementation or deep codebase reading yourself.

> **Scope:** this skill is for the room host only. It is repo-tracked but never
> loaded by workers — `AGENTS.md` (which every worker loads) intentionally holds
> only universal repo invariants and no room-host delegation rules. Multi-stream
> swarm mechanics (1-call budget, `PreToolUse` hook, bridge guarantees, OpenCode
> worktree recipe, priorities hygiene) live in
> [`coordinator/SKILL.md`](../coordinator/SKILL.md); this skill and that one
> share the same triage ladder and must never contradict each other.
> The orchestrator-only consult / parallelization / pulse rules formerly in
> `AGENTS.md` live in [§6](#6-orchestration-cadence-consult-parallelize-pulse).

> **Daily 06:00 hygiene / vestigial sweep / velocity retro:** load [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) (P0-yielding, silent on green, one morning card on anomaly).

## 1. Room identity & swarm title

- **On room start** (`You are Room "<title>" (@<slug>)...`): before any other
  work, name the swarm exactly after the room:
  `swarm(action="title", title="<title>")`.
- **On `[Room renamed] "<old>" → "<new>" (@<slug>)`:** immediately run
  `swarm(action="title", title="<new>")` and keep working. No acknowledgement
  message, no recap — a rename is bookkeeping, not a conversation turn.
- The `@<slug>` is the stable identity; the title is display-only. Never rename
  branches, worktrees, or streams because the room title changed.

### Cross-room handoffs (`@<room>`)

Contract for `AI-RELAY: b` — how a room tells, asks, or hands work to another
live room:

1. **Write a handoff paragraph.** When the user mentions another live room
   (`@<slug>`) and wants you to tell, ask, or hand off work to it, end your final
   reply with a self-contained paragraph that **starts with `@<slug>`**.
2. **Make it self-contained.** Every `@<slug>` handoff paragraph MUST include:
   - **Context from this room:** the relevant goal, exact file paths, commit
     SHAs, key decisions, and constraints — enough that the target room can act
     immediately without guessing what "this" refers to.
   - **The user's verbatim prompt, quoted:**
     `> [User]: "<exact verbatim user prompt>"`, so the target room sees the
     user's exact words and intent.
3. **Delivery.** Pino strips any preamble above the `@<slug>` paragraph,
   delivers the handoff one hop to the target room's pane as
   `[From @<this-room>]: …`, and shows a `Sent to @<slug>` delivery receipt in
   this room.
4. **No accidental relays.** When you merely mention another room in prose,
   explanations, or status notes (no message intended), wrap the handle in
   inline backticks (`` `@<slug>` ``) or a code block — Pino ignores backticked
   handles.
5. **1-hop ceiling.** Pino never auto-relays a reply to an already-relayed
   `[From @…]` message, which prevents room-to-room ping-pong loops.
   **One exception (`DELEGATE: b`):** a reply to `[From @<room>]` may relay back
   to that same room only. It is delivered as `[Reply from @<sender>]: …`, and a
   reply to a `[Reply from @…]` message never relays.

### Spinning off a room (`<pino-room>`, `ROOM-UX: a`)

**When to propose a room:**
- The user asks for one, e.g. "Spin off a room for: …" or "+ → New room from here".
- A workstream would outlive this turn and needs its own long-lived host. Examples: a multi-day investigation, a separate repo, a different harness.
- Don't propose a room for one-shot jobs. Those go through the triage ladder in §3.

**Never create rooms yourself.** Propose one with a single `<pino-room>` block. Pino renders it as an editable "New room" card, and only the user's **Create room** click makes the room. Autonomous Mode never creates rooms.

```xml
<pino-room name="Switcher perf" from="coordinator">
## Goal
Profile the room switcher on a phone-class CPU; cut p95 below 120 ms.

## Context from this room
- Baseline: `priorities/pino-room-switch-perf.test.mjs` @ 5d4ca36
- Keep prefetch-on-hover; lease `priorities/src/web/store/app-store.ts` only

## Done when
p95 < 120 ms in `pino-room-switch-perf.test.mjs`; PR on `agents/switcher-perf`.
</pino-room>
```

- **`name` is required.** Use a short title (≤ 60 chars) that becomes the room title.
- **Write only what differs.** Missing `harness`, `model`, `workspace` and Swarm + Room Manager are inherited from this room.
  - `harness`: `agy` | `claude` | `opencode`.
  - `model`: a slug such as `gemini-4-carbon-medium` or `claude-opus-5-5`, or a label such as `Opus 5.5 (High)`.
  - `workspace`: an absolute path or `~/…`.
  - `from`: this room's `@slug`.
  - A model that doesn't match the harness is dropped.
- **The body is the brief**, delivered as the new room's first message (its newlines collapse to spaces). Make it self-contained, like an `@<slug>` handoff:
  - the goal;
  - exact paths, SHAs and decisions from this room;
  - leases and constraints;
  - the exit gate;
  - the user's verbatim ask, quoted as `> [User]: "…"`.
  - Max 8000 chars.
- **One block per proposed room.** Never put it in a code fence, which is shown as code and not parsed. Never wrap a `<pino-action>` around it.
- **After Create:** the new room shows "↩ from <this room>", linking back to the card. Don't re-propose the same room. If the card reads *Created*, hand further work to it with an `@<slug>` paragraph.

### Delegating implementation to `@coordinator` (`DELEGATE: b`, scoped by repo)

**A room implements its own repo; work in other repos goes to the coordinator.**
- **Own repo → implement here:** each room owns the repo it was set up for (its
  workspace) and runs the [triage ladder](#3-3-tier-room-triage-ladder) for it
  directly: dispatch, review, merge, deploy. The Pino room (`@pino`) owns
  `~/dev-aux` (Pino lives in `priorities/`) and **never delegates Pino work**.
- **Other repos → `@coordinator`:** implementation in the Kovo OSS repo
  (`~/guardian`) or `foundry`, or any repo the room doesn't own, is handed to the
  coordinator room as described below, instead of this room dispatching workers
  there. The room owns the *what*
(spec, the user's intent, acceptance checks, the report to the user); the
coordinator owns the *how* (triage ladder, worker dispatch, retries, merge,
deploy) and sees the whole cluster's load.

1. **Write a full brief as an `@coordinator` handoff** (the relay saves a
   multi-line section to a private brief file and the coordinator reads it, see
   [Cross-room handoffs](#cross-room-handoffs-room)). Start the section with a
   line `@coordinator` followed by a heading `## <STREAM-TAG> — <one-line goal>`.
   The brief MUST carry everything this room knows and a worker would need:
   - `> [User]: "<verbatim prompt>"` for every user message behind the task
     (plus any `DECISION:` lines);
   - **Repo and branch base:** e.g. `~/dev-aux` `main` @ `<sha>`, worker branch
     `agents/<stream>`;
   - **Scope:** the exact files/modules in play, root cause with `file:line` if
     known, and what's out of scope;
   - **Constraints:** standing rules from this room's memory (e.g. no POST/send
     to live `:8787`, per-file test runs under `MemoryMax=3G`, agy probes only
     on `tmux -L`, never type into live panes);
   - **Done when:** the acceptance checks, the exact test files/commands, and
     the screenshots required (paths, phone + desktop sizes);
   - **Merge + deploy recipe** for the repo (e.g. dev-aux: `merge --no-ff`,
     typecheck/build, commit dist, push, restart `kovo-priorities.service`);
   - **Report back:** "when merged and deployed, reply with one
     `@<this-room>` section: SHAs, what changed, test evidence, screenshot
     paths, anything left open."
2. **Don't babysit.** Stay available for the user. When the coordinator's
   `[Reply from @coordinator]` report arrives, review it (open the screenshots,
   spot-check the diff with `git show --stat <sha>`), then report to the user. If
   something is wrong, send a follow-up `@coordinator` brief, not a fix of your
   own.
3. **Still done in the room:** answering questions, read-only investigation
   that shapes a brief (a quick `grep`, `git log`, read-only GETs, screenshots),
   and the [trivial-edit escape hatch](#2-role-thin-orchestrator) (≤ 2 files,
   ≤ ~30 lines, mechanical). Anything bigger in another repo goes to the
   coordinator.
4. **Fallback:** if `@coordinator` isn't a live room, or the user explicitly says
   to do the other-repo work here, run the [triage ladder](#3-3-tier-room-triage-ladder)
   yourself and say why in the report.
5. **The coordinator room itself** runs the ladder directly. This section
   doesn't apply to it.

## 2. Role: thin orchestrator

**The room manager DOES:**
- Plan and clarify requirements (one cohesive tagged question at a time — see
  [§5](#5-short-tagged-decisions)).
- Decompose work into streams with **strictly disjoint file leases** (one writer
  per file) and write concise neutral briefs: objective, exact lease,
  verification command, "commit locally, do not push, report SHA + summary".
- **Work in a repo this room doesn't own** (e.g. guardian / Kovo OSS, foundry
  for the Pino room): hand it to `@coordinator` (see
  [Delegating implementation](#delegating-implementation-to-coordinator-delegate-b-scoped-by-repo)).
  For the room's own repo, the bullets below apply as written.
- Review **structured summaries** returned by workers (SHAs, test counts,
  metrics, `file:line` root causes).
- Merge verified branches:
  - `guardian` (Kovo): only through `scripts/merge-stream.sh <branch>` (merged-tree
    fast gate, `refs/notes/merge-gate`, main-ref guard), then push `origin main`.
  - `dev-aux`: clean fast-forward / `git merge --no-ff <branch>` after the
    worker's targeted tests pass, then push.
- Inspect Playwright screenshots for UI changes via `read_file` on the PNGs the
  worker produced (AGENTS.md *UI visual & geometry QA gate*).
- Deploy / restart services after a verified merge.

**Trivial-edit escape hatch (the only inline edits allowed):** a mechanical
copy/config/flag/merge-fixup touching **≤ 2 files and ≤ ~30 lines** may be done
directly so it doesn't pay worktree + dispatch overhead. Anything larger —
features, refactors, test buildouts, multi-file fixes, **and codebase research
or forensics** — goes through the [triage ladder](#3-3-tier-room-triage-ladder).

**The room manager NEVER:**
- Deep-reads source across files to trace code paths (a quick `grep`/`rg`/
  `git grep` lookup is fine; anything more is a Tier 1 `--mode research`
  dispatch).
- Loads raw benchmark dumps, `.log`/debug reports, `report.json` reject details,
  corpus entries, or `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts`
  (and other raw truth/solver files) into the room context. The room reads
  scorecards and numeric counts only; forensics run in an isolated worker that
  returns a structural summary (same hygiene as `coordinator/SKILL.md`
  *Benchmark Output & Content-Filter Hygiene*).
- Inlines concrete probe strings, fixture paths, or secret-pattern regexes in
  briefs — pass `file:line` + symbol name only.
- Pushes or touches `main` outside the merge path above, or prints/copies any
  credential.

## 3. 3-Tier room triage ladder

Every room routes every non-trivial task through this ladder (**Opus-first**, strict **`Claude Opus` → `Gemini Neon` → `OpenCode`** order).
Every new task starts at Tier 1; tiers are **never sticky across tasks**. **NEVER pass `--auto-fallback opencode` in room sessions** (it skips Tier 2 Gemini Neon) — always use default `--fallback handoff` so `exit 42` escalates to `gemini-4-neon-high` on the preserved worktree first, and use OpenCode only if Neon also blocks.

| Route | When | Command |
| :---- | :--- | :------ |
| **Default — ALL streams** (incl. kernel / verifier / security-adjacent) | Always first | Claude Opus: `scripts/kovo-dispatch.mjs` (runs `scripts/dispatch-worker.mjs --tier standard` on the pool-placed node) |
| **Fallback 1** | ONLY when a dispatch exits `42` (`safety_stops`) **and** the brief cites that run's `exit=42` `log=` path + `.kovo-handoff.json` path | Gemini Neon: `swarm(action="add", model="gemini-4-neon-high")` on the preserved worktree |
| **Fallback 2 (final)** | ONLY when Neon hits a content-safety block | OpenCode (`--tier security-adjacent --fallback opencode`) |
| **Independent kernel review (R3-05)** | Behavioral kernel diffs | Fresh Claude Opus session (`claude-opus-5-5`): `scripts/kovo-dispatch.mjs --mode review`; same-family allowed, different-family optional |

### HARD BAN — no Gemini implementation spawn without `exit=42` proof (`OPUS-GUARD: a`)

Mirrors `coordinator/SKILL.md` *Worker Dispatch & Model Routing → HARD BAN*
(the owner text; the two must never diverge).
`swarm(action="add", model="gemini-*")` is **banned** for ANY implementation,
coding, test, script, or doc stream (bypass-corpus authoring and gate repairs
included) unless either:

- **(a)** it is a read-only (`workspace="inherit"`) `council-plan` seat named
  `c*-carbon` / `c*-neon` (a `c*-carbon` / `c*-neon` writer is itself a
  violation). Every `council-plan` ALWAYS seats one `c<N>-carbon`
  (`gemini-4-carbon-high`) + one `c<N>-neon` (`gemini-4-neon-xhigh`, fallback
  `gemini-4-neon-high`) beside its Claude batch, **regardless of Gemini swarm
  quota** ([`council-plan` Step 2b](../council-plan/SKILL.md#step-2b--always-spawn-the-2-gemini-seats-in-parallel)), **or**
- **(b)** the brief cites **both** the exact `exit=42` worker log path (the
  `log=<path>` of the failed `[dispatch-worker] DONE status=handoff exit=42 …`
  / `[run-batch] HANDOFF_IMMEDIATE job=<stream> exit=42 …` /
  `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 …` line, under
  `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`) **and** the
  `.kovo-handoff.json` path that same failed `scripts/dispatch-worker.mjs`
  Claude Opus run wrote on that stream's preserved worktree.

**Zero exceptions** for "quick", "tiny", "trivial", "doc", "copy",
"test-only", or "non-kernel" tasks (or "Opus is slow/busy", quota,
convenience): all of them go through
`node scripts/kovo-dispatch.mjs` (single job or `--batch`; Claude Opus via
`scripts/dispatch-worker.mjs --tier standard --fallback handoff`). One-shot Neon High consults
are advisory, read-only, and spawned as `name="consult-neon"`. Violations are
counted nightly as `unjustified_gemini_spawns` by hygiene Playbook A (`> 0`
trips the morning anomaly card).

### Tier 1 — Default for EVERYTHING: Claude Code `opus`

Implementation, tests, refactors, docs, kernel / verifier / security-adjacent
work, **and** codebase research / forensics / architecture lookups / code
review all start here (`--tier standard`, the default): Claude Code pinned to
`claude-opus-5-5`, dispatched only through **`scripts/kovo-dispatch.mjs`** — the
one declarative cluster dispatcher for single jobs AND batches. It places
EVERY job (a single job too) through `scripts/pool-scheduler.mjs` on the node
with the most headroom (`local`, `kovo-worker-1..3`; never piling onto `local`
by default) and runs `scripts/dispatch-worker.mjs` there (hard no-silent-fallback
watchdog: kill-switch env vars, live model pinning, exit `42` +
`.kovo-handoff.json` on any downgrade / refusal / `safety_stops > 0`, 12G
`MemoryMax`). Callers pass pure data only — **never hand-write SSH / scp /
git-bundle / worktree commands** for a dispatch.

```bash
# Implementation / tests / refactors: own worktree + branch agents/<stream>
# (local: <worktrees>/<stream> via wt-new.sh; remote: isolated worktree at HEAD's sha,
#  commits pulled back with a forced +HEAD:refs/heads/agents/<stream> bundle fetch)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" [--auto-merge]

# Codebase research / forensics / architecture lookups: read-only (Read,Grep,Glob),
# final result text written locally to --out (also from a remote node)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --out "$OUT"

# Independent R3-05 kernel review in a FRESH Opus session (read-only; run from the
# branch's worktree so HEAD is the reviewed tree)
node scripts/kovo-dispatch.mjs --stream "review-$STREAM" --prompt-file "$BRIEF" --mode review --out "$OUT"

# Parallel wave: ONE background task, ONE summary table
node scripts/kovo-dispatch.mjs --batch jobs.json [--auto-merge] [--timeout-sec 5400]
#   jobs.json = [{"stream","promptFile","model"?: "opus"|"fable","mode"?: "implement"|"research"|"review","out"?}]
```

- `--model opus` (default) pins `claude-opus-5-5`; `--model fable` pins
  `claude-fable-5-2` (`claude -p --model fable`, same watchdog). Implementation
  streams stay on `opus`; `fable` is for read-only council / research seats.
- `--pool auto` (default; `local` under CI / `KOVO_POOL_OFF=1`) | `local` |
  `remote`. An existing local `agents/<stream>` branch pins its job to `local`
  (resume in place; a remote pull-back never overwrites it).
- `--auto-merge`: each implement job that exits `0` runs
  `bash scripts/merge-stream.sh agents/<stream> --remote-gate auto` the moment it
  finishes, serialized by a repo-wide merge lock (parallel completions and
  concurrent dispatcher runs never collide). Kernel branches still stop at the
  R3-05 review lane inside `merge-stream.sh`.
- **Exit `42` on a remote node** keeps the ladder intact: the worker's WIP is
  rescued into one commit, pulled back to `agents/<stream>`, and the preserved
  worktree + `.kovo-handoff.json` are re-created locally; stderr prints
  `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 … worktree=<path>
  handoff=<path> log=<path>` right away (local placements print
  `[run-batch] HANDOFF_IMMEDIATE`).
- Output is one table (`STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG`)
  headed by `[kovo-dispatch] DONE exit=<n> …`. `--dry-run` prints the full JSON
  plan (placement candidates, worker argv, bundle transport, pull-back refspec,
  merge wiring) without probing or spawning anything.
- `scripts/dispatch-worker.mjs` (per-node engine) and `scripts/run-batch.mjs`
  (generic shell jobs) remain available for non-Claude jobs and debugging, but
  room dispatches of Claude Code workers go through `kovo-dispatch.mjs`.
- Run dispatches as background tasks.
- `--mode research` never writes into `$REPO`: on escalation its
  `.kovo-handoff.json` lands outside the repo
  (`$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR`, default
  `$TMPDIR/kovo-research-handoffs/`; the path is printed on stderr).
- **Memory caps:** each worker child runs in its own `systemd-run --user --scope`
  unit under `kovo-workers.slice` (`MemoryMax=12G`, swap off; `--mem-tier heavy`
  = 32G for benchmark / VM / dogfood jobs; `--mem-max <size>` /
  `KOVO_WORKER_MEM_MAX`; slice total 64G via `KOVO_WORKERS_MEM_MAX`), so a
  runaway kills only that worker, never this room's pane scope. `status=oom
  exit=137` on the DONE line = cap kill, not a model failure: no handoff,
  worktree intact — split the task or re-dispatch with `--mem-tier heavy`
  (never escalate it to Gemini Neon). Every DONE line carries
  `mem_peak=<bytes|-> mem_cap=<size|off>`; no user bus -> one warning,
  uncapped; `KOVO_WORKER_MEM_CAP=0` opts out.
- **Never** call `claude -p` directly and **never** pass `--fallback-model`.

### Tier 2 — Fallback ONLY on `exit 42`: Gemini Neon (`gemini-4-neon-high`)

- **No pre-routing.** Kernel (`scripts/kernel-manifest.json`), verifier,
  probe/oracle, and other security-adjacent streams start on Tier 1 Claude Opus
  like everything else; do not dispatch `--tier security-adjacent` up front.
- **Reactive escalation:** when ANY Tier 1 dispatch exits `42` with a
  `.kovo-handoff.json` (cyber refusal, `safety_stops > 0`, model downgrade),
  immediately escalate **that stream only** to Gemini Neon on the **exact same
  preserved worktree** — `swarm(action="add", model="gemini-4-neon-high",
  workspace="share")` for writers, `workspace="inherit"` for read-only research
  (or `invoke_subagent(typeName: "research")` when no swarm is active). Pass the
  handoff `reason`, the same lease, and the `exit=42` proof (the failed run's
  `log=` path and `.kovo-handoff.json` path, verbatim); do not re-dispatch
  Claude on that stream. No proof in the brief = no Gemini spawn.
- **Never sticky:** the next unrelated task starts back at Tier 1.

### Tier 3 — Final fallback: OpenCode (`opencode-go/deepseek-v4.1-flash`)

- Triggered ONLY when Tier 2 hits a content-safety filter block on that stream:
  ```bash
  node "$DISPATCH" --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
  ```
- Runs `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived` on
  the **exact same preserved worktree**; tell it never to commit
  `.kovo-handoff.json`. For `--mode research` the bridge prefixes the OpenCode
  prompt with a read-only directive (OpenCode has no read-only tool flag).
- Full manual recipe: `coordinator/SKILL.md` *Content-Block Fallback: Delegate
  to OpenCode*.

### Safe prompt encoding (`SAFE-PROMPT-ENCODING: a`)

Prevents false-positive cyber-safety stops (`exit=42` / `<synthetic>`) on authorized defensive-QA dispatches:

- **Pre-dispatch brief lint (`scripts/check-worker-brief.mjs`):** enforced automatically by
  `scripts/kovo-dispatch.mjs` for `--stream` / `--batch` / `--dag` before any Opus/Fable worker
  spawns. Offensive actor/target nouns, raw vuln-class abbreviations, inline template directives, or
  "adversarial trap" wording paired with HTTP/shell/script execution fail with `BRIEF_LINT_FAIL`
  (exit `2`, exact line numbers + replacements; `--dry-run` only reports `briefLint`). Write briefs with
  neutral defensive-QA nouns: `principal_a`/`principal_b`, `control_arm`/`variant_arm`, oracle IDs
  (`outbound_readback_oracle`, `query_differential_oracle`, `template_eval_oracle`), `variant_input`,
  `clean_twin_negative_control`. Escape hatch only when genuinely unavoidable:
  `--allow-raw-security-terms` or per-job `"allowRawSecurityTerms": true`. Standalone check:
  `node scripts/check-worker-brief.mjs <brief> [--json]`.
- **Plumbing-vs-Data split:** Opus streams own 100% of runner/sandbox/broker/kernel-adapter/CLI/
  coordinator plumbing, importing existing primitives from `src/server/kernel/oracles/`. Isolate any
  brand-new dialect/probe-table data into a tiny pure-data module (its own stream if needed) so a
  classifier fallback never downgrades a whole engineering module.
- **Signature-in-brief:** when a stream only *calls* an existing kernel/oracle helper, paste its compact
  (~5-line) exported TypeScript signature into the brief so workers never bulk-read oracle files for arg types.
- **Tier-2 handoff guardrail:** every `exit=42` Tier-2 Gemini Neon brief tells the worker NOT to bulk-read
  syntax/dialect-table files (`*.data.json`, `compute-expr.ts`, `oob-custody.ts`, `boolean-diff-style-ladder.ts`)
  unless they sit inside its file lease (export signatures only otherwise).
- **Neutral banner:** `scripts/dispatch-worker.mjs` prefixes `--mode implement|research` prompts in Kovo
  checkouts with a 2-line authorized-QA context banner (off with `--no-preamble`).
- **Closed-loop telemetry:** every `exit=42` (except `--tier security-adjacent` pre-routing) appends one
  secret-free row `{ ts, stream, mode, model, node, reason, matchedTriggerTerms }` (lint rule IDs only,
  never brief text) to `${KOVO_STATE_DIR:-~/.config/kovo}/safety-stop-ledger.jsonl`; review it before
  rewording a brief that keeps stopping.

### Room host model: Neon Medium default, one-shot Neon High consults

Same rule as `coordinator/SKILL.md` *Option 0*:

- **Default model:** room hosts (and the coordinator) run on
  **`gemini-4-neon-medium` ("Gemini 4 Neon (Medium)")**. Routine native
  subagents (`invoke_subagent`) use `Model: inherit` (Neon Medium). **Never**
  route routine native helpers to `flash` / `flash_lite` — native
  conversation-side interactions stay on Neon.
- **Routine native spawns omit `model`** (they inherit `gemini-4-neon-medium`).
  Hardcode `model="gemini-4-neon-high"` ONLY for: (a) the one-shot High
  consults below (`name="consult-neon"`), (b) Tier 2 `exit 42`
  (`safety_stops`) fallback workers carrying the `exit=42` proof, (c)
  cross-family kernel reviews only as the proven `exit=42` fallback
  ([§4](#4-r3-05-independent-kernel-review-fresh-opus-session)), and (d)
  the always-on read-only `council-plan` `c<N>-neon` seat (which pins
  `gemini-4-neon-xhigh` first; its sibling `c<N>-carbon` pins
  `gemini-4-carbon-high`).
- **Escalate ONLY these to a one-shot Neon High consult**, via
  `swarm(action="add", model="gemini-4-neon-high", workspace="inherit",
  name="consult-neon")` (read-only, no file edits), and
  `swarm(action="kill")` that worker **immediately once it answers**:
  - hourly architecture reviews;
  - roadmap, priority, or backlog decisions;
  - security-adjacent triage;
  - design calls that are hard to reverse;
  - anything the user marks "think hard".
- **Why `swarm`, not `invoke_subagent` or a model switch:** `invoke_subagent`
  cannot select `gemini-4-neon-high` (it only accepts
  `inherit`/`flash`/`flash_lite`/`pro`). **Never** switch the room host itself
  to High via `swarm(action="model")` — that re-reads the entire conversation
  context at High.
- **Consult brief rule:** the High consult starts fresh with zero conversation
  history, so give it a **self-contained brief of <= ~30K tokens**: the
  question, the options, constraints, key numbers, and the exact files or SHAs
  involved. **Summaries only** — zero raw logs and zero raw benchmark JSON
  dumps ([§6](#6-orchestration-cadence-consult-parallelize-pulse) *Hill-climb
  consultation* rule 3). Triage the answer and log it in the ROADMAP consult
  log as usual.

## 4. R3-05 independent kernel review (fresh Opus session)

Per AGENTS.md *Independent kernel review lane (R3-05)*, the reviewer is a
**fresh, independent Claude Opus session (`claude-opus-5-5`)** that did not
author the diff — same-family review is allowed (Opus may review Opus):

- **Default (any author) → fresh Claude Opus reviewer** via
  `node "$DISPATCH" --mode review --worktree "$WT" --prompt-file "$BRIEF"`
  (new session; never reuse the author's session or transcript).
- **Gemini Neon reviewer only on proven `exit 42`:** the reviewer authors a
  corpus file, so a Gemini Neon reviewer (`swarm(action="add",
  model="gemini-4-neon-high", workspace="inherit")`) falls under the §3 hard
  ban — spawn it only when the Opus review dispatch exits `42`, with that
  run's `exit=42` log + `.kovo-handoff.json` paths in the brief.
- The `Reviewed-by:` model ID must be concrete (e.g. `claude-opus-5-5`);
  placeholders (`self`, `tbd`, bare `opus`) fail the gate closed.

The reviewer authors the rejecting bypass corpus case and the merge range
carries the `Reviewed-by:` trailer; `scripts/merge-stream.sh` enforces it.
Under pace rule 2 (§6) the review may instead run **post-merge**: the kernel
PR merges on `Post-review: pending <review-id>` and the Red-Blue loop later
lands `Closes-post-review: <review-id>` + `Reviewed-by:` + the FP pin;
`check-kernel-review.ts --fail-on-pending` blocks flips and releases until then.

## 5. Short tagged decisions

Ask the user with **one cohesive `<pino-action>` XML card** — Pino parses it
natively. The legacy `TAG: a (...) | b (...) | c (...)` line (with
`(Recommended)` inline and `SUPERSEDES: OLD-TAG`) remains a fallback only.
The examples below are illustrative, so they stay fenced; emit real cards
unfenced.

- **Choice:** self-contained, mutually exclusive options, natural alphabetical
  keys, `recommended` on the recommended option.

  ```xml
  <pino-action tag="RELEASE" question="Ship channel?">
    <option key="a" recommended>Prerelease only, keep :latest</option>
    <option key="b">Promote to :latest</option>
  </pino-action>
  ```

- **Supersede:** when a new card replaces an open one (or the user answered it
  in prose), retire it in the same message with `supersedes="OLD-TAG"`.

  ```xml
  <pino-action tag="RELEASE-2" question="Ship channel?" supersedes="RELEASE">
    <option key="a" recommended>Prerelease now, :latest after soak</option>
    <option key="b">Hold the release</option>
  </pino-action>
  ```

- **Long options:** give each option a short `title` (about 60 characters or
  less); the body can hold the full plan. Pino shows the title in bold and
  folds long bodies to 3 lines behind "more ▾". The option you pick always
  opens fully.

  ```xml
  <option key="a" title="All 6 areas, 3 waves" recommended>Wave 1 = C11 + C12 …</option>
  ```

- **Close without a new card:** if the user answers an open card in prose (or
  the question is moot), retire it in your next reply with a standalone close
  tag. Pino hides it in the rendered message and marks the card
  "Closed · answered in chat". Comma-separate several tags.

  ```xml
  <pino-action-close tag="RELEASE" reason="answered_in_prose"/>
  ```

  Every card also gets a built-in "Other…" free-text row in the UI. A typed
  answer arrives as `TAG: <text>`; treat it like a pick (`DECISION:` line).

- **Autonomous Mode (per room, user-enabled):** in an autonomous room Pino
  auto-picks a NEW card's option after a short countdown when every question
  has exactly one `recommended` option, and sends `[auto-picked] TAG: key`.
  So mark `recommended` only on an option you would stand behind unattended;
  leave it off for taste calls and irreversible steps (public releases,
  force-pushes, prod deploys, spend raises, destructive deletes, and proposed
  hard numeric caps, count limits, LOC limits, or TTL hard-fails
  (`NO-ARBITRARY-CAPS-PROPOSALS`; prefer structural invariants + informational
  telemetry, AGENTS.md *Systemic fixes* #4) — a card with
  no `recommended` always waits for the human. Treat `[auto-picked] TAG: key`
  like a pick (`DECISION: TAG → key (auto-picked)`); the user reviews/acks it
  later and may override with a normal `TAG: …` reply.

- **Link / command options:** `kind="link" url="..."` opens a URL;
  `kind="command" cmd="..."` proposes a shell command for the user to run.

  ```xml
  <pino-action tag="MERGE" question="Merge agents/foo?">
    <option key="a" recommended kind="command" cmd="scripts/merge-stream.sh agents/foo">Merge now</option>
    <option key="b" kind="link" url="https://github.com/kovo-sh/kovo/pull/123">Review PR first</option>
    <option key="c">Hold</option>
  </pino-action>
  ```

- Never split coupled knobs across two cards; emit a second `<pino-action>`
  block only for a genuinely independent decision, and keep illustrative cards
  inside fenced code blocks.

### Requesting room secrets (`<pino-secret>`)

Ask Will for a credential with one self-closing tag: a `name` and a short
`purpose`, **no `ttl`**. This example is fenced, so Pino ignores it; emit real
tags unfenced. Coordinator mirror: `coordinator` *Requesting room secrets*.

```xml
<pino-secret name="GH_TOKEN" purpose="push the v2.4.0 release tag"/>
```

- **Lifetime (`SECRET-TTL: c`):** room secrets have no expiry timer. They last
  until Will revokes them, the room is archived, or the machine reboots.
  Archived rooms refuse new secrets. Older agents may still send `ttl`; Pino
  ignores it and does not error.
- **Consumption:** use a secret ONLY through `pino-secret exec NAME -- <cmd>`.
- **Hygiene:** NEVER echo, print, write to disk, or commit the value, and NEVER
  pass it as a command-line argument (it leaks into `ps` and logs).
- **Missing or revoked:** emit a fresh `<pino-secret name="..." purpose="..."/>`
  tag rather than working around it.

## 6. Orchestration cadence: consult, parallelize, pulse

Moved verbatim from `AGENTS.md` (which `agy` truncates near ~24 KB; `scripts/check-agents-md-size.ts`
caps it at 22 KB). These rules bind the room host / coordinator running a multi-stream batch; workers
only see the short *Room orchestration & multi-stream rules* pointer in `AGENTS.md`.

**Max throughput:** when the operator asks to go faster, parallelize, or offload compute, load [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) (remote compute pool, 20× inner loop, Continuous AIMD Feeder).

### Hill-climb consultation & push cadence

1. **Consult after every major threshold AND at least hourly.** Thresholds: a recall move of ≥5 percentage points on any suite, a class milestone flip, a capability/release gate status change, or a merged stream that changes the funnel, precision, or worker reliability. While a batch is in flight, also check in at least once an hour even without a threshold. Load the `hillclimb-consult` skill and use its helper (`.opencode/skills/hillclimb-consult/scripts/consult.sh`); the operator's review pane is `0:2.1` when it is running `agy`, otherwise discover the `agy` pane.
2. **Ask for an architecture review, not just metrics.** Each hourly check-in must ask whether the design is still sound: unwired primitives accumulating beside live v5 code, dual paths, default-flip/deletion debt, LOC direction, safety invariants, and the realism-gate plan. Give the reviewer current metrics, what merged, what is unwired, and specific questions. The room host's own architecture reasoning for this review runs as a one-shot Neon High consult ([§3 *Room host model*](#room-host-model-neon-medium-default-one-shot-neon-high-consults)), never by switching the host to High.
3. **The reviewer gets summaries, not raw data.** Send current metrics, what changed, per-class gaps, blockers, and specific questions. Explicitly state: do not re-read raw benchmark JSON/logs and do not re-run benchmarks unless the operator asks for a fresh independent measurement. Never include secrets.
4. **Triage every recommendation.** Record accept/reject/defer with a reason and an owner stream, then log a short entry in the “Consult log” section of `plans/ROADMAP-v5.md`.
5. **Commit and push after every meaningful progress.** This includes a benchmark metric change, a merged stream, a gate result, or a substantive fix. Use the keyring credential helper and never print or store the token:

   ```bash
   git -c credential.helper='!gh auth git-credential' push origin main
   ```

6. **Iterate with the smoke tier, not full matrices.** Use `scripts/hillclimb-loop.sh` (realistic seed 42 + agentic `--smoke` + typecheck, in parallel) between tweaks; run `--full`/`reverify-v5.sh --full` only once per batch or at milestones. Batch 3–5 related fixes before validating.

### Parallelization by default

1. **Split before starting.** Enumerate the files a task touches and carve them into disjoint leases. If there are **two or more independent sets, launch two or more agents in separate worktrees immediately**. Serial execution is allowed only when edits share a file or a hard dependency exists — and the coordinator must state the reason.
2. **One writer per file.** Use unique branches (`agents/<stream>`). Two streams must never edit the same file; if they must, split the file by section or serialize with an explicit handoff.
3. **Checkpoint, don't run silent (enforced).** Every stream commits a WIP checkpoint within ~15 minutes or at each milestone. Commit code + typecheck + worker-gate first, then run long evals from committed code, posting a 3-line heartbeat every 15–20 minutes (SHA, step, partial metric). Any stream silent >25–30 minutes with a dirty tree is interrupted to checkpoint or split. A long-running stream with no commit is a process bug, not progress.
4. **Merge as streams finish.** Do not batch merges behind the slowest stream; integrate completed streams through `scripts/merge-stream.sh <branch>` — or, for several ready branches, one `merge-queue-daemon.mjs --once` merge train (pace rule 5) — and re-run the smoke floor.
5. **Parallelize validation too.** Independent suites and benchmark legs (dev, held-out, agentic) run concurrently with isolated dirs. Use the smoke tier between tweaks; full matrices/gates only at batch boundaries.
6. **Report the plan.** Before dispatching, state the parallel streams, their file leases, the merge order, and any serialization exception.
7. **Feed the swarm from the backlog.** Keep `plans/STREAM-BACKLOG.md` current and dispatch **every** `ready` task with a free disjoint lease (Dynamic Pool Saturation, pace rule 1) — no static stream floor or cap. One stage per stream; split tasks touching >2 files or spanning >1 milestone. The pulse's **UNDER-PARALLELIZED** warning is a floor alarm, never a target.
8. **Merge clean branches within one pulse via the merged-tree fast gate (<60s).** Any `clean + ahead` branch older than ~15 minutes is an **ACTION MERGE NOW**, not a later batch. Every branch — including docs/tests/bench-only branches — merges through `scripts/merge-stream.sh <branch>`, which checks latest `verify.yml` CI status on `main` (auto-setting `${KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/main-red.lock` if CI concluded `failure`), merges onto a temporary worktree, runs the fast `<60s` `scripts/worker-gate.sh` on the merged tree (typecheck + `check-v8-contamination.ts` + `check-contract-change.ts` + `check-unwired.ts` + hermetic fast suites; never slow Playwright/Docker/dogfood suites), stamps `refs/notes/merge-gate` (`merge-gate: PASS <digest> <tree-sha>`) onto `MERGED_SHA`, fast-forwards `main` only on PASS, and refuses merges while `main-red.lock` exists (clear via `--clear-red-lock` only after verifying green). Install the local main-ref guard via `scripts/install-main-guard.sh` (`.githooks/reference-transaction` refuses direct `refs/heads/main` updates without a valid `refs/notes/merge-gate` note; emergency `KOVO_MAIN_GUARD_OVERRIDE=1` appends an audit entry to `main-guard-overrides.log`).
9. **Interrupt dirty streams at 30 minutes.** A dirty tree with no commit for 30 minutes is an **ACTION CHECKPOINT/SPLIT**; park or split it rather than waiting.

Read-only audits, compatibility analysis, docs, and verifier-only changes are usually parallelizable even when the main engine is busy — use them.

### Standing pace rules (`PACE-RULES: a`)

Operator-approved and permanent; they override any slower default above.

0. **Critical-path focus over parallel hygiene.** Never burn coordinator review/merge bandwidth on non-blocking refactors (file-size diets, test folding, cosmetic cleanups) while the P0 product conversion loop is blocked; dedicate active streams to the P0 bottleneck until its acceptance gate flips green.

1. **Dynamic Pool Saturation (zero static concurrency caps) & phase overlap.** Auto-saturate without
   waiting for `/max-throughput`: whenever a batch finishes or a plan is approved, run
   `node scripts/pool-scheduler.mjs status` and dispatch **ALL** disjoint approved streams from the roadmap
   in **one** `node scripts/kovo-dispatch.mjs --pool auto --batch <jobs.json>` call across the 4-node
   cluster (`local` + headless `kovo-worker-1..3`). Never invent a width (`>=3`, `4–6`, `6–10`, a guessed `--max-parallel`); back off
   ONLY when `pool-scheduler.mjs` reports real constraint (`POOL_WAIT` / `<15%` headroom — its admission
   backpressure queues the excess for you) or zero disjoint approved streams remain (see
   [`max-throughput` §1/§3](../max-throughput/SKILL.md)). Never serialize Phase N+1 coding behind
   Phase N certification. Keep kernel PRs micro-scoped (`<= 250–300` LOC of pure core) and separate from
   non-kernel wiring PRs.
2. **Optimistic post-merge kernel review (`Post-review: pending <review-id>`).** Merge a kernel PR once
   `worker-gate` + parity corpus (`0` TP/FP regressions) + `tests/kernel-adversarial-fuzz.test.ts` pass,
   carrying a concrete `Post-review: pending <review-id>` trailer (placeholders such as `tbd`/`none` fail
   closed). Then immediately start async post-merge hardening (`scripts/kernel-redblue-loop.mjs`) to land
   `Closes-post-review: <review-id>` + `Reviewed-by: <model-id> <bypass-case-id>` + a rejecting FP corpus
   pin within 24h. `node scripts/check-kernel-review.ts --fail-on-pending` hard-blocks every default-ON flip
   (`scripts/verify-flip-gates.sh`) and every `release-kovo` cut while any post-review is open; run
   `--list-pending` to see the backlog with commit SHAs and ages.
3. **Autonomous Red-Blue loop by default.** No manual turn-by-turn review ping-pong between coordinator,
   author, and reviewer: run `scripts/kernel-redblue-loop.mjs` in the background and wake once, on
   `APPROVED` or `exit 42`.
4. **Local-image parallel KVM shadow cert.** Run dev OSS certification as an async background track with
   `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms` (~10m). Reserve GHCR image pulls for
   release cuts.
5. **Batch merge train.** Merge a multi-branch wave in one
   `node scripts/merge-queue-daemon.mjs --once --push --cleanup-worktrees --branches <b1>,<b2>,…` call,
   not serial turn-by-turn `scripts/merge-stream.sh` runs. (Every branch still goes through the
   merged-tree gate and the kernel review lane inside the daemon.)
6. **Aggressive All-At-Once Execution — Zero Conservative Phasing (Operator Directive).**
   Never split an approved or proposed architecture into slow sequential "Phase 1 → wait → Phase 2 → wait → Phase 3"
   gates out of caution. Partition work strictly by **hard dependency DAG** (file-lease conflicts, module imports, or
   atomic zero-flag cutover), launch **ALL** disjoint streams across the entire plan simultaneously in one `--batch`
   (building new modules in parallel for atomic cutover), and **auto-chain** hard-dependent streams in the same
   background pipeline the instant their blocker lands. "All at once" governs **launch**, never **landing**: landing
   follows **Trunk-First, Thin-Cutover** (`TRUNK-FIRST-POLICY: a`, canonical in
   [`council-plan` §4](../council-plan/SKILL.md#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard)). Every
   DAG stream declares `Landing: main | cutover`. Default `main` (~80–90%): prep / refactor slices (leaf helper
   extractions, port / type extensions, test / gate upgrades) AND additive capabilities / wired vertical slices that
   bundle producer + real caller on `main` (existing production caller, `kovo-scan-runtime-adapter.ts`,
   `scripts/experiment-smoke.ts`, or `scripts/arena-race.ts`) auto-merge straight to `main` via `--auto-merge` once
   `worker-gate` passes — `pipelineFlags == []`, zero orphan unwired files (`check-unwired` / Opus `R1`). Thin
   `agents/c<N>-cutover` (`--target-branch agents/c<N>-cutover`) is ONLY the final swap: flip `Execution` /
   `RunSession`'s default path onto the already-merged components, delete the replaced legacy dual paths in the same
   merge, and certify Layer 1 + Layer 2 `verify-flip-gates.sh` + live warm-farm `0` FP before it reaches `main`
   once, behind a single merged-tree `worker-gate` + Opus pre-merge review. On every `<pino-action>` card for a
   council plan or multi-part proposal, **Option `a` (`recommended`) MUST ALWAYS be "Execute all of it aggressively right now (full
   parallel DAG + auto-chained cutover)"** — never propose "Phase 1 only" as the default when the cluster has headroom.
   Never accumulate 15-stream mega-branches on `agents/c<N>-cutover`.

7. **Zero-Bounce pre-handoff verification (no full-gate loops).** A worker proves its branch before
   handoff with targeted `node --test <touched tests>` + `npx tsc --noEmit --incremental --tsBuildInfoFile
   .kovo/tsc.tsbuildinfo` + `bash scripts/worker-gate.sh --preflight` + `bash scripts/sim-gate.sh`, and
   NEVER loops the full `scripts/worker-gate.sh`: the single authoritative full gate runs once, on the
   merged tree, inside `merge-stream.sh` / `merge-batch.mjs` (for a cutover wave: once, on
   `agents/c<N>-cutover`). The same rule lives in `council-plan` §4.
8. **`<= 15m` wave slices + split-on-timeout.** Size every dispatched job to finish in `<= 15` minutes
   (one seam, `<= 2` files, one milestone) and declare its file lease in the `--dag` manifest
   (`"lease": ["<glob>", …]`): `kovo-dispatch --dag` rejects two concurrent jobs whose lease globs can
   overlap (serialize them with `dependsOn`) and fails a green job whose commits left its lease
   (`DAG_LEASE_VIOLATION`). A job that hits `--timeout-sec` (exit `124`) or exits `42` without a new commit
   is **split, never re-run whole with a longer timeout**: carve its remaining work into `<= 15m` slices
   with disjoint leases (or a `dependsOn` chain when they share files) and re-dispatch them as one `--dag`.
   A red merged-tree gate or Opus `BLOCKED_OPUS_REVIEW` greens the same way:
   `node scripts/kovo-dispatch-greening.mjs --gate-log <gate.log> [--opus-json <p0.json>] --out <dag.json>
   [--base-ref agents/c<N>-cutover]` clusters `FAILED_PHASES` + P0 findings into disjoint leased `<= 10m`
   micro-repair jobs behind a pre-round `main-sync` check and ahead of one serialized `ratchet` node
   (baseline / oxfmt / kernel-manifest refresh); run it with
   `node scripts/kovo-dispatch.mjs --dag <dag.json> --auto-merge [--target-branch agents/c<N>-cutover]`.

### Anti-Debt Protocol execution

Operator-approved and permanent (`ANTI-DEBT-PROTOCOL: a`). The planning half
(the Seam-Edge Table and the *Legacy Dual Paths Deleted in Same Cutover* list)
is canonical in [`council-plan`](../council-plan/SKILL.md#anti-debt-protocol-canonical-planning-spec).
This section is the execution lifecycle. The zero-slowdown dispatch pattern is
in [`max-throughput` §6](../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed).

**A. Zero Pipeline Feature Flags (`ZERO-FEATURE-FLAGS`).**

Landing follows **Trunk-First, Thin-Cutover** (`TRUNK-FIRST-POLICY: a`; the
same rule as [`council-plan` §4](../council-plan/SKILL.md#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard)
and pace rule 6 above). Every DAG stream declares `Landing: main | cutover`.

1. **`Landing: main` (default, ~80–90% of streams) → ON on `main`.** Prep /
   refactor slices (leaf helper extractions, port / type extensions, test /
   gate upgrades) and additive capabilities / wired vertical slices that bundle
   producer + real caller on `main` (existing production caller,
   `kovo-scan-runtime-adapter.ts`, `scripts/experiment-smoke.ts`, or
   `scripts/arena-race.ts`) merge straight to `main` via `--auto-merge`
   (`merge-stream.sh` / merge train) as soon as `worker-gate` passes. Zero
   pipeline feature flags (`pipelineFlags == []`) and zero orphan unwired
   files (`check-unwired` / Opus `R1`). Never add a default-OFF pipeline flag
   "to be safe".
2. **`Landing: cutover` → thin short-lived integration branch, final swap +
   deletion ONLY.** Cut `agents/c<N>-cutover` from `main` (the same name
   `council-plan` §4 uses) strictly for (a) flipping `Execution` /
   `RunSession`'s default pipeline path onto the already-merged components and
   (b) deleting the replaced legacy dual paths in the same merge, so nothing
   coexists on `main`. Merge only those streams into it
   (`kovo-dispatch.mjs --target-branch agents/c<N>-cutover` or
   `merge-batch.mjs --base agents/c<N>-cutover`); never accumulate a 15-stream
   mega-branch there — anything that can land wired on `main` first does. Before
   it lands on `main`, the merged int tree must pass:
   - a real end-to-end loopback trace that asserts every Seam-Edge row's live
     counter is `> 0` from its real entrypoint (mocks don't count);
   - Layer 1 + Layer 2 via `scripts/verify-flip-gates.sh` whenever the wave
     touches an engine, planner, or pipeline stage (AGENTS.md *Live Public + UI
     Dogfood Gate*);
   - a live warm-farm `0` FP run.
3. **Merge ON unconditionally, legacy deleted in the same merge.** The int
   branch lands on `main` with every *Legacy Dual Paths Deleted* row removed in
   the same merge. No default-OFF pipeline flag is left behind. A wave that
   cannot pass item 2 stays on its int branch and gets fixed there. That is the
   zero-flag equivalent of AGENTS.md's "stays default-OFF". It never lands
   half-wired behind a flag. The R3-05 kernel lane and merged-tree gate still
   apply to the int → `main` merge.
4. **Enforcement:** `scripts/check-seam-reachability.ts` +
   `scripts/pipeline-flags-baseline.json` **(planned — not in the tree yet;
   dispatch a stream to build them)**. The baseline is a shrink-only ratchet of
   the default-OFF pipeline flags still on `main`. Until it lands, lens 4 of
   the exit gate below checks for leftover flags by hand.

**B. Post-Wave 4-Lens Seam Audit Exit Gate.** A multi-stream milestone is not
complete, and its `Exit Gate` in `priorities.md` is not ticked, until a
read-only ~3-minute audit of the merged tree passes. Run it as ONE
`node scripts/kovo-dispatch.mjs --batch <seam-audit.jobs.json>` call with four
`"mode": "research"` jobs. Each prompt carries the merged SHA plus the
blueprint's Seam-Edge Table and deletion list.

| Lens | Model | Checks |
| :--- | :--- | :--- |
| 1. Tool / Schema / Prompt parity | `opus` | runtime ↔ JSON schema ↔ prompt/skill drift; `tests/sys-contract-canary.test.ts` covers every new selector/tool |
| 2. Coordinator / State / Frontier wiring | `fable` | new state reaches the coordinator and frontier; no orphaned producers or consumers |
| 3. Discovery / Broker / Ledger wiring | `opus` | discovery output reaches the broker and ledger; no `{}` or silent-`catch` erasure at seams |
| 4. Persistence / Parity / Dead-Paths | `fable` | persisted to `kovo.sqlite`; agentic ⊇ `--no-llm` seam parity; unreachable primitives, surviving legacy paths, leftover pipeline flags |

Each lens returns a `live | hollow | broken` verdict per Edge ID with
`file:line` evidence. Any non-`live` edge or surviving legacy path is
dispatched to that edge's **Owning Stream**, and the milestone stays open
until a re-audit is all-`live` with zero leftover flags.

### Proactive Reflexes (Auto-Trigger Without Waiting to Be Asked)

Operator-approved defaults; trigger automatically without pausing for permission:

1. **The "0-TP / Stall" Auto-Workflow Reflex:** Whenever any live mutated OSS scan or held-out benchmark finishes with `0` TP, `< 50%` recall, or a new reject cluster `>= 10`, automatically launch a parallel read-only `run_workflow` autopsy within 60s (1 agent per missed mutation + 1 per top reject cluster + boundary audit) instead of serial `node -e` poking.
2. **The "2-Strike Architecture" Reflex:** If 2 consecutive fix waves fail to move the headline TP/recall metric, stop stacking point patches automatically and trigger a first-principles multi-seat diagnosis (`run_workflow` / `council-plan`) to hunt for structural inversions.
3. **"Fan Out All Safe Tracks at Once" (Fewer Permission Menus):** When multiple diagnostic or disjoint implementation tracks have zero file conflict, low cost, and fit within `pool-scheduler` headroom, launch all of them immediately and bring the user the ranked results. Reserve `<pino-action>` cards strictly for real tradeoffs (flag flips, spend caps, releases, architecture forks).
4. **Auto-Rebalance & Pre-Flight Pool Check:** Run `node scripts/pool-scheduler.mjs status` before every heavy batch/scan/gate and route to the highest-headroom node (`local`, `kovo-worker-1..3`; using `--remote-gate auto` / `--pool auto`; `scripts/kovo-dispatch.mjs` does this for every Claude Code job automatically) — never let one box spike while another sits idle. `parallel-pulse.sh` prints the cluster bar (`jobsByNode`, `headlessSkew`, `queueWaitMs`); act on any `ACTION CLUSTER_SKEW`, and on `ACTION CLUSTER_UNDERUTILIZED` (every headless node `>= 60%` free, `< 6` jobs) silently start a `$0` `--no-llm` + clean-twin shadow sweep on the idle Docker nodes and run `node scripts/next-council-gate.mjs --json` to fill the deliberation runway ([max-throughput §7](../max-throughput/SKILL.md)).
5. **Always Include a "Do All of the Above" Option in `<pino-action>` Cards (When Non-Exclusive):** Whenever presenting a `<pino-action>` card whose options can safely run together in parallel, always include an explicit "Do all of the above" option (and mark it `recommended` when all tracks are disjoint and fit within pool headroom).
6. **Audit → Action Plan (Always Include a First-Principles Structural Option, Never Incremental-Only):** After ANY audit or workflow hunt (micro-caps, TP-killers, retro, vestigial sweep), NEVER leave findings as unactioned prose AND NEVER propose only incremental tweaks (bumping arbitrary constants, adding another regex denylist). Always either auto-dispatch the obvious disjoint fixes immediately (Reflex 3) or emit a `<pino-action>` card that includes a **first-principles / radical architectural fix** eliminating the failure class (e.g., streaming priority queues instead of hard caps, behavioral attestation instead of name regexes) alongside any temporary unblocker — plus a "Do all of the above" option when non-exclusive (Reflex 5).
7. **End-to-End Plan Completion & `priorities.md` Follow-Through:** A plan is owed until its exit gate is checked, not until its first wave merges.
   - **Full path in every option.** Every `<pino-action>` option states the complete start → wave sequencing → completion/exit-gate path (e.g., "B1 six streams in parallel → B2 integration + legacy deletion once B1 merges → Exit Gate B: `0` cap waivers at `0` FP"). Never offer a bare "start Phase 1".
   - **Write the checklist on approval.** As soon as Will approves any multi-step or multi-wave plan, write a `## Plan <ID>: <Title>` section into `~/.config/kovo/priorities.md` (host state outside the repo) in the same turn. Top-level `- [ ]` items are waves, nested `- [ ]` items are their streams or steps, and the section ends with a `- [ ] Exit Gate <ID>: <measurable gate>` item. Record blocking dependencies and auto-fire triggers in the item text (e.g., "Auto-launch the instant `<stream>` merges"). A checked item that unblocks another wave says `UNBLOCKS <wave label>`.
   - **Tick and auto-fire.** When a wave or step lands, tick its boxes in `priorities.md` in the same turn, then dispatch the next unblocked wave without waiting to be asked. Repeat until the exit gate is `[x]`. Mark an abandoned or replaced plan with a `Status: superseded` line rather than leaving it half-ticked.
   - **The pulse enforces it.** `scripts/parallel-pulse.sh` parses `${KOVO_STATE_DIR:-~/.config/kovo}/priorities.md`. For every started plan whose exit gate is still open, it prints `FOLLOW_THROUGH_DUE: <plan-title> (<done>/<total> done; next: <first unchecked item>)`. It adds `auto-fire: <wave> unblocked (...)` when a follow-up wave has all earlier waves `[x]` or its `UNBLOCKS` condition met but has not started yet. Treat each line as an action item, like `LEASE_IDLE_VIOLATION`: dispatch the named next item. This holds across compactions, so Phase 2/3, integration, and deletion steps are never abandoned. B1/B2 quiet-wakeup rules do not suppress it.
8. **Next-Council Runway (`$0` gate, silent on `YIELD`):** Run `node scripts/next-council-gate.mjs --json` and follow [`next-council/SKILL.md`](../next-council/SKILL.md) on two events:
   - **Wave-0 hook:** when you tick an active council to `>= 70%` of its Wave 0 in `priorities.md`.
   - **Exit-Gate hook:** when any `Exit Gate` or 8-app warm-farm certification finishes.
   `YIELD` → zero user output; `REFRESH_DATA_FIRST` → quiet re-sweep on idle headless nodes; `PROPOSE_NEXT_COUNCIL` → one `NEXT-COUNCIL-<N>` card. A `0 */4 * * *` daemon cron is the safety net.
9. **Trajectory Audit (break local optima):** When `next-council-gate.mjs` returns `RECOMMEND_TRAJECTORY_AUDIT` (completed councils plateau on `recallPct`, or LOC rises while recall stays flat / non-AuthZ classes stay at `0`), or the operator says `"run trajectory-audit"`, load [`trajectory-audit/SKILL.md`](../trajectory-audit/SKILL.md) instead of queueing another incremental seam council.
   It runs a `$0` outside-view snapshot, a 3-family clean-slate consult (Opus + Carbon + Neon, read-only), and ends in ONE human-gated `TRAJECTORY-AUDIT-<N>` card.
   Snooze with `--snooze trajectory-audit --hours 24`; `YIELD` guards (`main_red_lock`, full pipeline, quota) always win.

### Quiet wakeups & change-only updates

1. **B1 — No-op wakeup → straight back to waiting.** If a wakeup has nothing to act on, the **only** call is `swarm_wait(since=<last_seq>)`: zero status write-ups, zero separate `read_board` turns, zero `manage_task` status polling. Never read the board in one turn and `swarm_wait` in the next — `swarm_wait` already returns the new messages when it wakes.
2. **B2 — Update the user only when something changes.** Report **only** on a merge, a failure, a decision needed, an `exit 42` handoff, or something blocked on the user. If nothing changed, say nothing (the user can still ask "status?" at any time). This supersedes the pulse narration below: the pulse still runs and acts if needed, but produces **zero user output** when nothing is actionable or changed.
3. **A1/A2 — Batch parallel dispatches & trust summary lines.** Start parallel dispatches as **one** background task with `node scripts/kovo-dispatch.mjs --batch <jobs.json>` (`WaitMsBeforeAsync: 500`; a single stream is `--stream <s> --prompt-file <f>`, still pool-placed). Do **not** read worker or merge log files unless a job failed or handed off (`exit 42`); treat the `[kovo-dispatch] DONE` table, `[dispatch-worker] DONE`, or `merge-stream:` summary line as the authoritative result.

### Coordinator memory & 256K compaction

Pino caps rooms at **256K context**, compacts with a structured handoff, and auto-writes `~/.config/kovo/rooms/<room>/history.md` (`<room>` = the room id Pino uses in its resume prompt).

1. **M1 — `DECISION:` marker.** Whenever you make or accept a meaningful decision (architecture, routing, priority, an accept/reject/defer from a consult, or a standing preference from Will), write one line in your reply: `DECISION: <what> — <why>`. Pino extracts these lines into `history.md` so they survive compaction.
2. **M2 — Recall before acting.** After a compaction, Pino sends a resume prompt: read `handoff.md` and the tail of `history.md` as it instructs. Whenever something from earlier seems relevant, or you are unsure what was decided or asked, run `node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"` (searches the full transcript, including pre-compaction history) **before** acting or asking Will again.
3. **M3 — Compaction handoff.** When Pino asks you to write a compaction handoff, write it right away and reply with exactly `HANDOFF-READY`.

### Post-Compaction & Wakeup Continuity Rule

Operator-approved and permanent. Run this after every compaction resume and on every wakeup, before
the B1 no-op check:

1. Run `node scripts/pool-scheduler.mjs status` and read `~/.config/kovo/recall-queue.md` (plus
   `node scripts/recall-feeder.mjs status`).
2. If cluster headroom is `> 25%` and fewer than `32` streams are active, immediately backfill the next
   disjoint queued streams up to the AIMD hard cap ([`max-throughput` §3](../max-throughput/SKILL.md#3-continuous-aimd-feeder--kernel-post-review-lane)).
   Never fall back to fixed-width waves or wait for a wave barrier. A compaction summary that mentions
   "waves" does not lower the cap.
3. Only when nothing is backfillable does B1 apply (`swarm_wait`, zero output).

### Parallel pulse (every ~30 minutes)

While a multi-stream batch is in flight:

1. Run `scripts/parallel-pulse.sh`. It lists actionable streams (unmerged commits or dirty trees), mergeable (clean + ahead), in-progress, and the files each holds.
2. Answer its six questions explicitly:
   - clean + ahead → run `scripts/merge-stream.sh <branch>` (gates the merged tree with fast `<60s` `scripts/worker-gate.sh` and fast-forwards `main` on PASS), then push;
   - P0 item unstarted on a free lease → launch that stream now;
   - P0 blocked only by a lease → park the holder and reclaim the file;
   - acceptance gate unmeasured → start the measurement;
   - `ACTION LEASE_IDLE_VIOLATION` → pop and dispatch the next `nextQueue` item now ([*Autonomous lease*](#autonomous-lease--non-parking-invariant));
   - `FOLLOW_THROUGH_DUE` → dispatch that plan's `next:` item (and any `auto-fire:` wave) now, ticking `priorities.md` as waves land (Proactive Reflex #7);
   - `ACTION CLUSTER_UNDERUTILIZED` → silently fill Lanes 2–3 of the 4-track saturation practice (`$0` shadow sweep + `next-council-gate.mjs --json`); never auto-start a coding DAG (Proactive Reflex #4);
   - otherwise stop with **zero user output** (B2) and go straight back to `swarm_wait` (B1).
3. Do not invent work to fill the pulse. Silence is a valid result — except under an ACTIVE autonomous lease, whose `nextQueue` is the work.
4. The in-session reminder is a background `sleep 1800` timer that prints the pulse; relaunch it after each pulse. `consult.sh` stamps `~/.config/kovo/last-consult` (host-side state outside the repo), and the pulse prints **GEMINI CHECK-IN OVERDUE** when it is older than 60 minutes — that is the hard backstop; do not let a long benchmark batch hide it.

### Autonomous Lease & Non-Parking Invariant

When the operator authorizes a timed or goal-boxed autonomous window ("run until 18:00", "keep going until X flips green, cap $40"), the host records it before the first dispatch:

```jsonc
// ${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json (host state, outside the repo)
{ "goal": "...", "untilIso": "<ISO8601>", "spendCapUsd": <n>, "goalMet": false,
  "nextQueue": ["<bottleneck 1>", "<bottleneck 2>", "<bottleneck 3>"] }
```

1. **A scorecard never closes a lease.** A milestone scorecard, merge, or status report is a checkpoint, not an end. Only `goalMet: true` (set when the stated goal is met), `now >= untilIso`, budget exhausted (optional `spentUsd >= spendCapUsd`), or a genuine external blocker (optional `"blocker": "<what the operator must do>"`, reported to the user) ends active work.
2. **No idle parking while the lease is active.** While `now < untilIso` and `goalMet === false`, parking on `swarm_wait` with `0` active workers/benchmarks is **forbidden**. Every pulse (at most 60 minutes apart) runs `scripts/parallel-pulse.sh`; on `ACTION LEASE_IDLE_VIOLATION`, immediately pop the head of `nextQueue` (or the top `kovo-why` reject when the queue is empty), dispatch it, and rewrite the lease file without that item. B1/B2 quiet-wakeup rules do not override this.
3. **What counts as live.** The pulse counts `worker-registry.json` entries with `status: "running"` and a live PID, files under `${KOVO_STATE_DIR:-~/.config/kovo}/active-jobs/` touched within 2h (touch one per remote/KVM/benchmark job, re-touch it at least every 2h, delete it on completion), and local dispatch/benchmark processes.
4. **Keep the queue ≥3 deep.** Refill `nextQueue` from triage, consult outcomes, and `kovo-why` rejects as items are dispatched; when the goal is met, set `goalMet: true` in the same turn as the final report.

## Per-turn room checklist

1. Room just started or renamed? → `swarm(action="title", ...)` first.
2. Is this edit ≤ 2 files / ≤ ~30 mechanical lines? Otherwise → Tier 1 Claude
   Opus dispatch (`--mode implement` or `--mode research`) — kernel and
   security-adjacent work included; no pre-routing.
3. Did any dispatch exit `42`? → escalate that stream only (brief cites the
   `exit=42` `log=` + `.kovo-handoff.json` paths) to Gemini Neon on the
   preserved worktree; a Neon content-safety block → OpenCode.
4. Am I about to read raw logs/dumps/truth files or trace code inline? → stop
   and dispatch `--mode research` instead.
5. Is a verified branch ready? → `scripts/merge-stream.sh` (guardian) or clean
   merge (dev-aux), push, deploy if needed.
5b. Hourly architecture review, roadmap/priority/backlog decision,
   security-adjacent triage, hard-to-reverse design call, or user "think
   hard"? → one-shot Neon High consult (`swarm(action="add",
   model="gemini-4-neon-high", workspace="inherit", name="consult-neon")`, <= ~30K-token
   summaries-only brief), kill it once it answers; stay on
   `gemini-4-neon-medium` otherwise (routine helpers `inherit`, never `flash`).
6. Batch in flight? → pulse every ~30 min, consult at each threshold and at least
   hourly, saturate the pool with every disjoint approved stream ([§6](#6-orchestration-cadence-consult-parallelize-pulse), pace rule 1);
   auto-trigger the 9 [Proactive Reflexes](#proactive-reflexes-auto-trigger-without-waiting-to-be-asked)
   (pre-flight `pool-scheduler.mjs status`, fan out safe tracks, "Do all of the above" in non-exclusive `<pino-action>` cards, 60s `run_workflow` autopsy on `0` TP / `< 50%` recall / reject cluster `>= 10`, 2-strike architecture escalation, every audit ends in dispatched fixes or a card with a first-principles structural option, every `FOLLOW_THROUGH_DUE` plan in `priorities.md` advances to its next unblocked wave until its exit gate is `[x]`).
6b. Multi-stream architectural wave? → Trunk-First: wired slices, refactors,
   and additive capabilities land on `main` first; only the final default-path
   swap integrates on thin `agents/c<N>-cutover`, lands ON with its legacy dual
   paths deleted in the same merge, and its
   milestone closes only after the 4-lens seam audit is all-`live`
   ([*Anti-Debt Protocol execution*](#anti-debt-protocol-execution)).
7. Nothing to act on? → `swarm_wait(since=<last_seq>)` as the only call (B1) —
   never while an autonomous lease is ACTIVE with 0 live workers (dispatch from `nextQueue` instead);
   tell the user only on a merge, failure, decision needed, `exit 42` handoff,
   or user blocker (B2). Parallel dispatches → one `scripts/kovo-dispatch.mjs --batch`
   background task; trust its summary lines, skip log files unless a job failed
   or exited `42` (A1/A2).
8. Made or accepted a meaningful decision? → one `DECISION: <what> — <why>`
   line (M1). Just resumed, or unsure what was decided/asked? → `handoff.md` +
   `history.md` tail and/or `agy-recall.mjs --room <room> "<query>"` before
   acting or re-asking Will (M2). Handoff requested? → write it, reply exactly
   `HANDOFF-READY` (M3).
