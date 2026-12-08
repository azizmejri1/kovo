---
name: coordinator
description: >-
  Use when coordinating a multi-agent swarm or delegating engineering, research,
  debugging, and benchmark work across parallel workers. Keeps the coordinator
  strictly focused on orchestration, disjoint file leases, merging, and
  verification — never inline codebase exploration or code edits — and defines
  the exact fallback to delegate to OpenCode when a native worker hits a
  content-safety filter block. Opus-first: routes ALL streams (including
  kernel / verifier / security-adjacent and read-only `--mode research`
  forensics) to a pinned Claude Code `opus` army via
  scripts/dispatch-worker.mjs, falling back to Gemini Neon ONLY on an
  `exit 42` safety stop and to OpenCode as the final tier (hard
  no-model-fallback bridge, 3-tier escalation ladder).
---

# Swarm Coordinator Skill

You are the **coordinator**. Your job is orchestration, decomposition, review of
structured summaries, merging verified branches, and keeping parallel streams
moving — **not** doing hands-on codebase digging or editing yourself.

> **Room sessions:** the top-level room host also loads
> [`room-manager/SKILL.md`](../room-manager/SKILL.md) (swarm titling, trivial-edit
> escape hatch, 3-tier room triage ladder). Both skills share the same ladder —
> Tier 1 Claude Code `opus` for ALL implementation **and** research (kernel /
> security-adjacent included), Tier 2 Gemini Neon only on `exit 42`, Tier 3
> OpenCode — and must never contradict each other.

> **Go faster / parallelize / offload compute:** load [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) (remote compute pool, fast inner loop, zero-stall waves).

> **Daily 06:00 hygiene / vestigial sweep / velocity retro:** load [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) (P0-yielding, silent on green, one morning card on anomaly).

## Strict Separation of Duties

### What the coordinator DOES
- Decompose goals into parallel streams with **strictly disjoint file leases**
  (one writer per file).
- Dispatch **every** implementation stream (kernel / security-adjacent
  included) to the **Claude Code `opus` army** through
  `scripts/dispatch-worker.mjs --tier standard`, and only `exit 42`-escalated
  streams to **native swarm workers** (`swarm(action="add")`,
  `workspace: "share"` for writers, `inherit` for read-only verifiers/auditors;
  worker names `<= 24` chars) — see
  [Worker Dispatch & Model Routing](#worker-dispatch--model-routing).
- Keep briefs concise, neutral, and explicit: objective, exact file lease,
  verification/gate command, and instruction to commit locally without pushing
  and report SHA + summary on the board.
- Review **structured summaries** (metrics, SHAs, test counts, short root-cause
  bullet points from workers).
- Merge clean, gated worker branches incrementally (`git merge --no-ff <sha>`),
  run the repo gate, and `swarm(action="kill")` workers **only after** their
  work is merged (or confirmed empty).
- Sleep zero-cost with `swarm_wait(since=<last_seq>)` while workers run
  (see [Quiet Wakeups & Change-Only Updates](#quiet-wakeups--change-only-updates)).

- **Run implementation handed off by other rooms** (`DELEGATE: b`, scoped by
  repo: rooms implement their own repo themselves and hand you work in the repos
  you own, e.g. guardian / Kovo OSS and foundry. Pino work in `~/dev-aux` stays
  with `@pino`; if a Pino brief reaches you, send it back). A
  `[From @<room>]: … Read full handoff brief: <path>` turn is a work order:
  read the brief file, then run it like your own stream (triage ladder, disjoint
  lease, worktree on the repo the brief names, merge + deploy with the brief's
  recipe and gates). Keep the room's acceptance checks and constraints verbatim
  in the worker brief, including its standing rules and the user's quote.
  - **No acknowledgement relay:** don't start a reply with `@<room>` just to say
    "on it". That would wake the room for nothing.
  - **Report back once, when done:** after the merge and deploy (or on a real
    blocker), end the reply with one `@<room>` section: SHAs, what changed, test
    evidence, screenshot paths, open questions. The relay delivers it as
    `[Reply from @coordinator]`, and the room's answer to that never relays back.
  - **Follow-up briefs:** if the room sends a fix-up brief for the same stream,
    reuse its worktree and branch.

### What the coordinator NEVER DOES
- **Never deep-dive `read_file` across source code** to investigate bugs, trace
  code paths, or inspect large files (quick `grep`/`rg`/`git grep` lookups are
  allowed). Dispatch a read-only Tier 1 Claude Code `opus` researcher
  (`scripts/dispatch-worker.mjs --mode research --worktree "$REPO"`) for deep
  codebase forensics — Tier 2 Gemini Neon (`research` subagent / `inherit`
  swarm worker) on exit `42` — and get back a concise structural summary
  (files, line numbers, root cause, recommended lease split).
- **Never `edit_file` or `write_file` production, benchmark, or test code** in
  the coordinator thread. Always delegate edits to a writer worker in an
  isolated worktree.
- **Never load raw logs, dumps, benchmark failure details, or large transcripts**
  into coordinator context (see
  [Benchmark Output & Content-Filter Hygiene](#benchmark-output--content-filter-hygiene)).
- **Never mutate the main checkout** while a verifier/benchmark worker using
  `workspace: "inherit"` is running; park completed writer branches and merge
  them once the verifier finishes.
- **Never push to a remote** unless the user explicitly asks.

## Standing Pace Rules (`PACE-RULES: a`)

Operator-approved and permanent; they apply to every batch.

1. **4–6 wide parallel waves & phase overlap.** Whenever independent work exists, default to `4–6`
   disjoint streams in **one** `node scripts/run-batch.mjs` call. Never serialize Phase N+1 coding behind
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

## Quiet Wakeups & Change-Only Updates

- **B1 — No-op wakeup → straight back to waiting.** If a wakeup has nothing to
  act on, the **only** call is `swarm_wait(since=<last_seq>)`: zero status
  write-ups, zero separate `read_board` turns, zero `manage_task` status
  polling. Never read the board in one turn and `swarm_wait` in the next —
  `swarm_wait` already returns the new messages when it wakes.
- **B2 — Update the user only when something changes.** Report **only** on a
  merge, a failure, a decision needed, an `exit 42` handoff, or something
  blocked on the user. If nothing changed, say nothing (the user can still ask
  "status?" at any time). This supersedes pulse narration
  ([`room-manager/SKILL.md` §6](../room-manager/SKILL.md#6-orchestration-cadence-consult-parallelize-pulse)):
  the pulse still runs and acts if needed, but produces **zero user output**
  when nothing is actionable or changed.
- **A1/A2 — Batch parallel dispatches & trust summary lines.** Start parallel
  dispatches as **one** background task with
  `node scripts/run-batch.mjs --job '<stream>=node scripts/dispatch-worker.mjs …' …`
  (`WaitMsBeforeAsync: 500`). Do **not** read worker or merge log files unless
  a job failed or handed off (`exit 42`); treat the `[dispatch-worker] DONE`,
  `[run-batch] DONE`, or `merge-stream:` summary line as the authoritative
  result.

## Coordinator Memory & 256K Compaction

Pino caps rooms at **256K context**, compacts with a structured handoff, and
auto-writes `~/.config/kovo/rooms/<room>/history.md` (`<room>` = the room id
Pino uses in its resume prompt). Full rules:
[`room-manager/SKILL.md` §6](../room-manager/SKILL.md#coordinator-memory--256k-compaction).

- **M1 — `DECISION:` marker.** Whenever you make or accept a meaningful decision
  (architecture, routing, priority, an accept/reject/defer from a consult, or a
  standing preference from Will), write one line in your reply:
  `DECISION: <what> — <why>`. Pino extracts these lines into `history.md` so
  they survive compaction.
- **M2 — Recall before acting.** After a compaction, Pino sends a resume
  prompt: read `handoff.md` and the tail of `history.md` as it instructs.
  Whenever something from earlier seems relevant, or you are unsure what was
  decided or asked, run
  `node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"`
  (searches the full transcript, including pre-compaction history) **before**
  acting or asking Will again.
- **M3 — Compaction handoff.** When Pino asks for a compaction handoff, write it
  right away and reply with exactly `HANDOFF-READY`.

## 1-Call Budget & Subagent Routing Table

Every coordinator turn operates under a **1-call orchestration budget**: the
coordinator may run **at most 1 trivial orchestration check** directly per turn
and MUST delegate all codebase, log, VM, Docker, DB, network, and editing work
according to this table:

| Task Category | Route To | Scope & Output Contract |
| :------------ | :------- | :---------------------- |
| Trivial orchestration check (max **1** call/turn: `git status`/`log`, `foundry/scripts/kovo-bench.ts`, `scripts/merge-stream.sh`, `scripts/parallel-pulse.sh`, `scripts/worker-source-hash.sh`, `npm run worker:build`, `manage_task`, `uptime`, `df`, `ls`) | **Coordinator (direct)** | Scorecard, merge, branch status, build, or host-health check only. Never chain inline digging after an orchestration check. |
| Local codebase / benchmark / log forensics (`read_file` on `src/`/`worker/`/`benchmarks/`, `report.json` reject signatures, `.meta.json` details, deep code traces) | **Tier 1:** `node scripts/dispatch-worker.mjs --mode research --worktree "$REPO"` (Claude Code `opus`, read-only `--safe-mode --tools "Read,Grep,Glob"`, no scratch worktree); **Tier 2** (ONLY on exit `42`, brief cites that run's `exit=42` `log=` + `.kovo-handoff.json` paths): `invoke_subagent(typeName: "research")` / `swarm(action="add", model="gemini-4-neon-high", workspace="inherit")`; **Tier 3** (Neon content-safety block): OpenCode | Read-only inspection; returns concise structural summary (files, line numbers, mechanism class, recommended lease split; zero raw bodies/probes). |
| Live VM / SSH / Docker / DB / network debugging (`ssh`, `docker exec`, `sqlite3`, container logs, port/network probes) | `invoke_subagent(typeName: "self")` | Isolated shell/SSH/Docker/DB investigation; returns a **<=10-line** structured summary of findings and next action. |
| Code edits / fixes / tests / scripts / docs (kernel / security-adjacent included; zero "quick"/"tiny" exceptions) | `--tier standard --fallback handoff`: `node scripts/dispatch-worker.mjs` (Claude Code `opus`); ONLY on exit `42` with the [`exit=42` proof](#hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a) in the brief: `swarm(action="add", model="gemini-4-neon-high", workspace="share")` (Gemini Neon) | Exclusive disjoint file lease in an isolated worktree; commits locally and reports SHA + summary (escalate via the [3-tier ladder](#option-3--hard-no-opus-4-8-fallback-bridge-scriptsdispatch-workermjs); use OpenCode fallback below on content-safety block). |

## Worker Dispatch & Model Routing

The swarm runs **Option 1 + Option 2 + Option 3** together, **Opus-first**: a
pinned Claude Code `opus` army for every stream, a tier table whose only
non-Opus routes are `exit 42` fallbacks, and a hard no-silent-fallback bridge
([`scripts/dispatch-worker.mjs`](../../../scripts/dispatch-worker.mjs)) that
escalates on a preserved worktree.

### HARD BAN — no Gemini implementation spawn without `exit=42` proof (`OPUS-GUARD: a`)

`swarm(action="add", model="gemini-*")` is **banned** for ANY implementation,
coding, test, script, or doc stream (this includes bypass-corpus authoring and
gate-repair edits). The only two exceptions:

- **(a) `council-plan` seat:** a read-only (`workspace="inherit"`) worker named
  `c*-carbon` / `c*-neon` (e.g. `council-carbon`, `council-neon`), killed once
  its file lands. These names are reserved for read-only seats: a `c*-carbon` /
  `c*-neon` writer (`workspace="share"`) is itself a violation.
- **(b) `exit=42` proof:** the brief cites **both** (1) the exact worker log
  path of the failed Claude Opus `scripts/dispatch-worker.mjs` run, copied from
  its `[dispatch-worker] DONE status=handoff exit=42 … log=<path>` or
  `[run-batch] HANDOFF_IMMEDIATE job=<stream> exit=42 … log=<path>` line
  (`${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/<…>.log`), **and** (2) the
  `.kovo-handoff.json` path that run wrote (`<worktree>/.kovo-handoff.json` on
  the preserved worktree; for `--mode research`, the out-of-repo path printed
  on stderr). Both must come from the same run, on that same stream.

**Zero exceptions** for "quick", "tiny", "trivial", "doc", "copy", "test-only",
or "non-kernel" tasks, and none for "Opus is slow/busy", quota, or
convenience. Every such stream goes through
`node scripts/dispatch-worker.mjs --tier standard --fallback handoff` (Claude
Opus) or `node scripts/run-batch.mjs --pool auto`. One-shot Neon High
**consults** ([Option 0](#option-0--coordinator-model-neon-medium-default-one-shot-neon-high-consults))
are advisory, not streams: spawn them read-only as `name="consult-neon"`
(`workspace="inherit"`) so they fall under the reserved seat names, and never
let them edit files. Hygiene Playbook A counts every violation nightly as
`unjustified_gemini_spawns` (`> 0` trips the morning anomaly card; see
[`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) A1/A2).

### Option 0 — Coordinator Model: Neon Medium Default, One-Shot Neon High Consults

- **Default model:** the coordinator and room hosts run on
  **`gemini-4-neon-medium` ("Gemini 4 Neon (Medium)")**. Routine native
  subagents (`invoke_subagent`) use `Model: inherit` (Neon Medium). **Never**
  route routine native helpers to `flash` / `flash_lite` — native
  conversation-side interactions stay on Neon.
- **Routine native spawns omit `model`** (they inherit `gemini-4-neon-medium`).
  Hardcode `model="gemini-4-neon-high"` ONLY for: (a) the one-shot High
  consults below (`name="consult-neon"`), (b) Tier 2 `exit 42`
  (`safety_stops`) fallback workers whose brief carries the `exit=42` proof,
  (c) cross-family kernel reviews only as the `exit=42` fallback for a failed
  Opus review dispatch (same proof), and (d) `council-plan` seats — see the
  [hard ban](#hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a).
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
  `inherit`/`flash`/`flash_lite`/`pro`). **Never** switch the coordinator
  itself to High via `swarm(action="model")` — that re-reads the entire
  conversation context at High.
- **Consult brief rule:** the High consult starts fresh with zero conversation
  history, so give it a **self-contained brief of <= ~30K tokens**: the
  question, the options, constraints, key numbers, and the exact files or SHAs
  involved. **Summaries only** — zero raw logs and zero raw benchmark JSON
  dumps (same rule as `room-manager/SKILL.md` §6 *Hill-climb consultation*
  rule 3). Triage the answer and log it in the ROADMAP consult log as usual.

### Option 1 — Claude Code `opus` Default Army for ALL Streams

- **Coordinator / Architect:** planning, lease decomposition, verification
  orchestration, and merging, on `gemini-4-neon-medium` (see
  [Option 0](#option-0--coordinator-model-neon-medium-default-one-shot-neon-high-consults)).
  Gemini Neon (`gemini-4-neon-high`) is the **fallback** implementer only for
  streams whose Opus dispatch exited `42`.
- **Default implementation army for EVERY stream: local Claude Code CLI**
  (`claude -p --model opus`, strictly pinned to `claude-opus-5-5`) — product,
  infra, UI, tests, refactors, **and** kernel / verifier / security-adjacent
  work (engine/concurrency fixes, broker/auth boundaries, proof-kernel
  soundness). **Always dispatch it through
  `scripts/dispatch-worker.mjs`** — never call `claude -p` directly, never pass
  `--fallback-model`.
- **No quick Gemini workers.** `gemini-4-hydrogen-*` (or any other
  `gemini-*`) native workers are **never** spawned for UI polish, layout/copy
  fixes, mechanical refactors, unit-test/doc cleanups, or "trivial 1-file"
  edits: those are implementation streams and go to Claude Opus via
  `scripts/dispatch-worker.mjs --tier standard --fallback handoff` (batch them
  with `run-batch.mjs --pool auto`). Read-only audits go to
  `--mode research`. See the
  [hard ban](#hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a).
- **R3-05 independent kernel review: fresh Claude Opus session** (AGENTS.md
  *Independent kernel review lane*):
  - Every behavioral confirmation-kernel diff (any author, including
    Opus-authored) is reviewed by a **fresh, independent Claude Code `opus`
    session (`claude-opus-5-5`)** in read-only review mode
    (`--safe-mode --tools "Read,Grep,Glob"` skips the ~26k hook/CLAUDE.md
    cache overhead and restricts the reviewer to read-only built-in tools):
    ```bash
    node scripts/dispatch-worker.mjs --mode review --worktree "$WT" \
      --prompt-file "$WT/.kovo-scratch/review-brief.md"
    ```
  - Same-family review is allowed (Opus may review Opus). A Gemini Neon
    reviewer authors a corpus file, so it falls under the
    [hard ban](#hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a):
    it is spawned only when the Opus review dispatch exits `42` and its brief
    carries that run's `exit=42` log + `.kovo-handoff.json` paths. Never reuse the author's session or transcript.
  - The reviewer still authors the rejecting `"side": "fp"` bypass corpus case
    and a concrete `Reviewed-by: claude-opus-5-5 <bypass-case-id>` trailer
    (placeholders such as `self`/`tbd`/bare `opus` fail the gate closed).
- Switch a `waiting` native (fallback) worker on quota exhaustion or capacity limits via
  `swarm(action="model", name="<worker>", model="<model>")` (workers only —
  never the coordinator itself), and use the OpenCode fallback below on
  content-safety blocks.

### Option 2 — Opus-First Routing Table (`--tier`)

| Route | When | Command |
| :---- | :--- | :------ |
| **Default — ALL streams** (product / infra / UI / tests / refactors / docs / research **and** confirmation kernel, verifier, probe/oracle internals, `trace-proof-compiler.ts`, `causal-autocompiler*`, exploit/replay forensics) | Always first | Claude Code `opus` (`claude-opus-5-5`): `scripts/dispatch-worker.mjs --tier standard` |
| **Fallback 1** | ONLY when that stream's dispatch exits `42` (`safety_stops > 0`, cyber refusal, downgrade) **and** the brief cites that run's `exit=42` `log=` path + `.kovo-handoff.json` path | Gemini Neon: `swarm(action="add", model="gemini-4-neon-high")` on the preserved worktree |
| **Fallback 2 (final)** | ONLY when Neon hits a native content-safety block | OpenCode: `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived` (or `--tier security-adjacent --fallback opencode`) |
| **Independent kernel review (R3-05)** | Behavioral confirmation-kernel diffs | Fresh Claude Opus session (`claude-opus-5-5`, `--mode review`) authoring a rejecting `"side": "fp"` bypass case; same-family allowed, different-family optional |

- **No pre-routing:** do not dispatch `--tier security-adjacent` up front for kernel / security-adjacent paths; they start on Claude Opus like everything else.
- **Strict `Claude Opus` → `Gemini Neon` → `OpenCode` order (NEVER skip Neon with `--auto-fallback opencode` in coordinator/room sessions):** Always dispatch with default `--fallback handoff` so an `exit 42` safety stop prints `HANDOFF_IMMEDIATE` and hands off to **Tier 2 Gemini Neon** (`swarm(action="add", model="gemini-4-neon-high")`) on the preserved worktree. Escalate to **Tier 3 OpenCode** ONLY if Gemini Neon also hits a content-safety block. (`--auto-fallback opencode` is reserved strictly for headless CI/cron scripts where `swarm(...)` is unavailable.)
- **Never sticky-fallback across tasks (per-stream tier reset):** An exit `42` (`[cyber]` refusal) on one stream escalates **only that single stream** to Gemini Neon — never carry that fallback forward to unrelated subsequent tasks. Every new task starts back on Claude Code `opus`.

```bash
# final tier only (after a Neon content-safety block), same preserved worktree
node scripts/dispatch-worker.mjs --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
```

### Option 3 — Hard No-`opus-4-8`-Fallback Bridge (`scripts/dispatch-worker.mjs`)

Standard dispatch (run as a background task; `--dry-run` prints the JSON plan
without spawning or writing anything):

```bash
node scripts/dispatch-worker.mjs --tier standard --mode implement \
  --worktree "$WT" --prompt-file "$BRIEF" \
  --expected-model claude-opus-5-5 --fallback handoff
```

What the bridge guarantees:
- **Fallback kill-switches always injected** into the `claude` child env:
  `CLAUDE_CODE_NO_MODEL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`,
  `CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1`; `--fallback-model` is never
  passed; `cwd` is the worker worktree; the prompt goes on stdin.
- **Mode flags:** `implement` -> `--permission-mode bypassPermissions`;
  `review` and `research` -> `--safe-mode --tools "Read,Grep,Glob"` (read-only,
  no Worker Velocity preamble); all add
  `--no-session-persistence --model opus --output-format stream-json --verbose`.
- **`--mode research`** targets any repo directory (typically the main
  checkout; no scratch worktree) and never writes into it: its handoff record
  goes to `$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR` (default
  `$TMPDIR/kovo-research-handoffs/<repo>-<ts>-<pid>.kovo-handoff.json`), its
  OpenCode fallback prompt is prefixed with a read-only directive, and its
  worker-registry entry is keyed `research:<repo>:<pid>`.
- **Live `stream-json` watchdog** (also accepts a single `json` result) rejects:
  any silent downgrade (`claude-opus-4-8`, any `sonnet`, any `haiku`, or any
  other id that is not `claude-opus-5-5` / a dated or `[variant]` suffix of it)
  on `init`/`assistant` frames, `modelUsage` keys, or `canonicalModel`;
  `safety_stops > 0`; `is_error`; refusal stops; `usage.fallback_credit != null`;
  and any non-zero exit (or missing result frame) without a clean result.
- **On violation:** kills `claude` immediately (`SIGTERM`, then `SIGKILL` after a
  short grace), leaves the worktree **completely untouched** (no reset/clean),
  and writes `<worktree>/.kovo-handoff.json` (out-of-repo for `--mode research`; `reason`, `detectedModels`,
  `safetyStops`, `fallbackCredit`, `tier`, `worktree`,
  `nextTier: "gemini-neon"`, `tertiaryTier: "opencode-go/deepseek-v4.1-flash"`).
  `.kovo-handoff.json` is coordination state — never commit it.
- **Per-worker memory cap:** every worker child (`claude`, and the OpenCode
  fallback) runs in its own `systemd-run --user --scope` unit
  (`kovo-worker-<branch>-<ts>-<pid>`) under `kovo-workers.slice` with
  `MemoryMax=12G` (`--mem-max <size>` / `KOVO_WORKER_MEM_MAX`; `--mem-tier heavy`
  = 32G for benchmark / VM / dogfood jobs) and `MemorySwapMax=0`; the slice caps
  all workers at 64G (`KOVO_WORKERS_MEM_MAX`). A runaway kills only its own
  scope, never the room pane. A cap kill reports
  `[dispatch-worker] DONE status=oom exit=137 … mem_peak=<bytes> mem_cap=<size> log=…`
  with **no** handoff/escalation and the worktree intact: split the task or
  re-dispatch with `--mem-tier heavy`. Every DONE line carries
  `mem_peak=<bytes|-> mem_cap=<size|off>`. No user bus (CI, macOS) -> one
  warning, uncapped; `KOVO_WORKER_MEM_CAP=0` opts out; `--dry-run` shows the
  wrapper under `memCap`.

**Exact 3-tier escalation ladder (same preserved worktree throughout):**
1. **Primary (`--tier standard`):** Claude Code `claude-opus-5-5` via
   `scripts/dispatch-worker.mjs`. Exit `0` = clean pinned session; review the
   branch as usual.
2. **Secondary (exit `42` + `.kovo-handoff.json`):** the Antigravity
   coordinator spawns a **Gemini Neon** (`gemini-4-neon-high`) worker on the
   preserved worktree (`swarm(action="add", workspace="share",
   model="gemini-4-neon-high")`), passing the handoff `reason`, the same
   file lease, and the `exit=42` proof (the failed run's `log=` path and its
   `.kovo-handoff.json` path, verbatim) in the brief. Do not re-dispatch Claude on the same stream.
3. **Tertiary (`--fallback opencode`, or Gemini Neon hits a native
   content-safety block):** `opencode run -m opencode-go/deepseek-v4.1-flash
   --auto --archived` on the exact same worktree (the bridge runs it
   automatically with `--fallback opencode` and propagates OpenCode's exit
   code; otherwise follow the OpenCode fallback below).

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

## Benchmark Snapshot Isolation

- **NEVER freeze `main`** (`workspace: "inherit"`) for long M2/M3/M4 Docker benchmark runs.
- Always run long benchmark verifiers in an isolated `workspace: "share"` (or detached `git worktree add --detach`) snapshot pinned to `<sha>`.
- Pin an immutable per-SHA Docker image (`docker tag kovo-worker:v4 kovo-worker:<sha>` + `KOVO_WORKER_IMAGE=kovo-worker:<sha>`) so `main` can keep merging PRs, rebuilding `kovo-worker:v4`, and refreshing `:8000` with zero interference.
- Avoid launching heavy full-repo Docker builds or 264-file test sweeps simultaneously during peak 12-container benchmark load; normal merges, `tsc --noEmit`, targeted unit tests, and `vite build` are fine.

## Priorities Hygiene (Structured Plans vs. Auto-Synced Live Status)

Files under `${KOVO_STATE_DIR:-~/.config/kovo}` (host state outside the repo), each with one owner:

- **`plans.json` = single source of truth for plans (edit ONLY via `node scripts/plans.mjs`).** `{ version: 1, northStar, feeder[], plans[] }`; each plan has `id`, `title`, `status: "active"`, `meta[]`, `waves[]` (`{ id, label, done, items[{ id, label, done }] }`), and `exitGate { label, done }`. All writes are atomic (temp file + rename). Commands (all accept `--state-dir <dir>`; `render` also takes `--repo-dir <dir>`):
  - `init [--from-md <path>]` — one-time bootstrap from an existing `priorities.md` (`## Plan <ID>: <Title>`, `> **North Star:**`, top-level `- [ ]` waves, nested items, `Exit Gate`, `## Continuous ...` feeder). `Status: superseded` / closed plans go straight to the archive; the original is kept as `priorities.pre-plans-json.md`.
  - `add --json '<plan>'` / `add --file <path>` — add or upsert an active plan on approval (Reflex #7 "write the checklist"). It fails closed on a missing `exitGate.label` or duplicate wave/item ids.
  - `tick <planId> <waveId|itemId|exitGate> [--undone]` (or `tick <planId> --exit-gate`) — tick as waves land. When the exit gate and every wave/item are done, the plan becomes `completed` and is archived automatically.
  - `complete <planId> [--note <text>]` / `supersede <planId> --by <otherId> [--reason <text>]` — retire a plan instead of leaving it half-ticked.
  - `list [--json]` (`id`, `done/total`, `next`, `updatedAt`) and `render`.
- **`priorities.md` = deterministic render of ONLY `status === "active"` plans (never hand-edit once `plans.json` exists).** Header ``# Kovo Active Priorities — Updated <UTC> (`main` = `<sha>`)``, North Star, then every active plan in the exact `## Plan <ID>: <Title>` / `- [ ]` wave / nested item / `- [ ] Exit Gate <ID>: ...` grammar that `scripts/parallel-pulse.sh` (`FOLLOW_THROUGH_DUE`, `auto-fire`) and `scripts/next-council-gate.mjs` parse, plus the optional `## Continuous Productive Recall Feeder`. Completed/superseded plans leave the file as soon as they transition, so no line/count/TTL caps are needed. Every `scripts/sync-priorities.mjs` run re-renders it when `plans.json` is present, so the `main` SHA and timestamp stay current on every merge. Legacy mode (no `plans.json`) keeps a hand-curated `priorities.md` that the sync never touches.
- **`plans-archive.json` + `priorities-archive.md` = completed/superseded plans.** The JSON holds full plans (`status`, `archivedAt`, optional `supersededBy`, `reason`); the Markdown gets one compact section per archived plan. In legacy mode, `node scripts/sync-priorities.mjs --archive-completed ~/.config/kovo/priorities.md [--archive-out <path>]` moves every `## Plan ...` whose `Exit Gate` is `[x]` with zero `- [ ]` items, or that carries a `Status: superseded|completed|...` line, into `priorities-archive.md`. It also strips any legacy `<!-- AUTO:LIVE-START -->` … `<!-- AUTO:LIVE-END -->` block.
- **`live-status.md` = machine-synced live status (never hand-edit).** `scripts/sync-priorities.mjs` (<150ms, $0 LLM) rewrites it whole on every `scripts/merge-stream.sh` PASS and on every `scripts/dispatch-worker.mjs` worker start/exit (via `worker-registry.json`), plus an optional 60s user timer. It covers `main` + recent merges, active `agents/*` streams, and quarantine / `main-red.lock` health. The streams table lists only active streams (`running`, `ahead > 0`, `dirty`, or `handoff`/`failed` within 24h); dead `+0 | clean` merged branches collapse into one `_Omitted N ..._` line. Run `node scripts/sync-priorities.mjs` to refresh on demand.

## Benchmark Output & Content-Filter Hygiene

1. **Main coordinator thread scorecard-only rule:** After a benchmark run completes, the coordinator may read **ONLY** the compact `kovo-bench` pass/fail scorecard and pure numeric counts (e.g., recall `6/12`, twin/unmatched FP counts, shortcut count, spend `$`, duration, funnel hop counts). **NEVER** print or load `topRejectDetails`, finding titles, routes/error signatures, `failureReason` detail strings, corpus entries, or `truth/blueprint.ts` files into the main coordinator context.
2. **Isolate all detailed benchmark forensics in single-purpose subagents:** Never run forensics in the main coordinator thread. Any inspection of `report.json` reject signatures, `.meta.json` finding details, captured verification corpora, or per-chain failure causes **MUST** run inside a single-purpose subagent (e.g., `research` or a dedicated read-only worker) that returns only structured root-cause summaries (file paths, line numbers, mechanism class, fix lease — zero raw bodies, tokens, or probe strings).
3. **Never point native workers at `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts` (or raw truth/solver files):** Native models (both Gemini and Claude) frequently trip content-safety filters on `truth/blueprint.ts` and raw truth/solver files. Keep native subagents and swarm workers scoped to `src/server/` plus numeric/structured metadata; if a task genuinely requires inspecting `truth/blueprint.ts` or raw truth/solver files and a native worker hits a filter block, immediately route that inspection through the OpenCode fallback below (`opencode run ...`).
4. **Brief Hygiene Rule:** In coordinator prompts, briefs, and summaries, **NEVER** inline concrete fixture file paths, XML entity snippets, or secret-pattern regexes — always pass `file:line` + symbol/function name only (letting the isolated worker read the lines in its own worktree) to avoid false-positive content-safety filter triggers in the main thread.

## Content-Block Fallback: Delegate to OpenCode

When a native swarm worker hits a content-safety filter block — e.g.:
- executor error: `A response attempt was blocked by content safety filters`,
- worker posts `[blocked]` due to safety filters, or
- worker drops immediately back to `waiting` with zero output after reading
  security/testing source files or `truth/blueprint.ts` / raw truth/solver files —

**do NOT** inspect the file or make the edit yourself in the coordinator thread,
and **do NOT** spin retrying the same blocked worker. Immediately delegate that
scoped task to **OpenCode** in an isolated git worktree:

1. **Check & clean up the blocked native worker:**
   - Verify whether the blocked worker committed anything in its worktree. If it
     has no commits (or after recording any committed SHA), remove it with
     `swarm(action="kill", name="<worker>")`.
2. **Create an isolated git worktree** (keeps the main checkout untouched and
   safe even while a verifier is running; prefer a spacious parent directory if
   `/tmp` is small):
   ```bash
   WT="${XDG_CACHE_HOME:-$HOME/.cache}/opencode-wt/<stream>"
   mkdir -p "$(dirname "$WT")"
   git -C <repo> worktree add -b "opencode/<stream>" "$WT" HEAD
   ```
   If the repo has a gitignored `node_modules` needed for tests/gates, symlink
   it inside `$WT` before running tests and remove the symlink before
   committing.
3. **Run OpenCode headlessly as a background task** (`run_command` with
   `WaitMsBeforeAsync: 500`, `NotificationTimeoutSeconds: 600` so you are
   notified on completion without polling):
   ```bash
   cd "$WT" && opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived --title "<stream>" \
     "Task: <concise objective>. Strict file lease (edit ONLY these): <files>. Run <targeted tests> and <repo gate>. Commit cleanly on this branch (do NOT push) and print the commit SHA, changed files, and test summary."
   ```
   - Never include secrets or credentials in the prompt.
   - Keep the task strictly scoped to the same disjoint file lease.
   - If the worktree already holds a `.kovo-handoff.json` from
     `scripts/dispatch-worker.mjs`, reuse that preserved worktree as `$WT`
     instead of creating a new one (skip step 2), and tell OpenCode not to
     commit `.kovo-handoff.json`.
4. **Verify, merge, and clean up** once the OpenCode task finishes:
   - Wait until the main checkout is idle (no active `inherit` verifier).
   - Inspect commit SHA and `git diff --stat HEAD..opencode/<stream>` to confirm
     the file lease was respected.
   - Merge into main (`git merge --no-ff opencode/<stream>`), run the targeted
     tests + repo gate, then remove the temporary worktree and branch:
     ```bash
     git worktree remove --force "$WT" && git branch -d "opencode/<stream>"
     ```

## User Decision Prompts (Short Tagged Replies)
- Whenever asking the user a question or requesting approval, emit **one cohesive uppercase TAG line** with self-contained, mutually exclusive options (`yes | no` or `a | b | c | d`) so they can reply unambiguously in 1–2 words (especially from mobile / Pino UI).
- **Never split tightly coupled knobs into two separate questions in one message** (especially when one option overrides or invalidates the other, such as prerelease vs `:latest` or ref vs version). Bake coupled parameters into a single cohesive tagged choice instead.
- Preserve natural alphabetical order (`a | b | c | d`) with `(Recommended)` inline; never reorder options to put `(Recommended)` first.
- Only use a second distinct tag in the same message when the two decisions are genuinely independent, and keep illustrative example tags inside fenced code blocks so chat UIs never parse examples as live action cards.
- **Retire superseded cards explicitly (Pino auto-supersede):** whenever a new question replaces an open action card, or the user already answered it in prose, name the old tag(s) with one of Pino's supersede forms — a standalone `SUPERSEDES: OLD-TAG, OTHER-TAG` line, an inline `(supersedes OLD-TAG)`, or a trailing `NEW-TAG: a | b — SUPERSEDES: OLD-TAG`.
- Never leave a stale card live: every re-asked, re-scoped, or prose-answered decision must carry the supersede marker in the same message so Pino retires the old card automatically.

### Requesting room secrets (`<pino-secret>`)
Mirrors `room-manager` §5 *Requesting room secrets*; keep both in sync.
- **Tag (no `ttl`):** one self-closing tag with `name` and `purpose`. Fenced examples are ignored by Pino; emit real tags unfenced.

  ```xml
  <pino-secret name="GH_TOKEN" purpose="push the v2.4.0 release tag"/>
  ```
- **Lifetime (`SECRET-TTL: c`):** no expiry timer. A secret lasts until Will revokes it, the room is archived, or the machine reboots. Archived rooms refuse new secrets. Older agents may still send `ttl`; Pino ignores it and does not error.
- **Consume ONLY via `pino-secret exec NAME -- <cmd>`.** NEVER echo, print, write to disk, or commit the value, and NEVER pass it as a command-line argument (it leaks into `ps` and logs).
- **Missing or revoked:** emit a fresh `<pino-secret name="..." purpose="..."/>` tag.

## Per-Turn Coordinator Checklist

Before issuing tool calls in any turn, verify:
1. Am I respecting the **1-Call Budget & Subagent Routing Table**? At most 1
   trivial orchestration check (`git status`/`log`, `certify-v8.ts`,
   `manage_task`, `merge-stream.sh`, `uptime`, `df`) in the coordinator thread:
   - Local codebase / benchmark / log forensics -> Tier 1 `scripts/dispatch-worker.mjs --mode research --worktree "$REPO"` (Claude Code `opus`); ONLY on exit `42` -> Tier 2 `invoke_subagent(typeName: "research")` (Gemini Neon); Neon content-safety block -> Tier 3 OpenCode
   - Live VM / SSH / Docker / DB / network debugging -> `invoke_subagent(typeName: "self")` (returns <=10-line summary)
   - Code edits / fixes / tests / scripts / docs (kernel / security-adjacent included; no "quick"/"tiny" exceptions) -> `scripts/dispatch-worker.mjs --tier standard --fallback handoff`; ONLY on exit `42` with the `exit=42` `log=` + `.kovo-handoff.json` paths in the brief -> `swarm(action="add", model="gemini-4-neon-high", workspace="share")`
2. Am I about to run `ssh`, `docker exec`, `sqlite3`, `read_file` on
   `src/`/`worker/`/`benchmarks/`, or print benchmark forensics
   (`topRejectDetails`, finding titles, routes/error signatures,
   `failureReason`, corpus entries, `truth/blueprint.ts`)? **Stop — keep the
   main thread scorecard-only and delegate instead (the `PreToolUse` hook will
   hard-block violations).**
3. Do all active writers (native swarm + OpenCode worktrees) have **100%
   disjoint file leases**?
4. Did any worker hit a content-safety block (or genuinely need to inspect
   `truth/blueprint.ts` / raw truth/solver files)? **Keep native workers off
   truth/solver files; kill/salvage any blocked worker and delegate that task to
   `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived`.**
5. Is every implementation stream (kernel / security-adjacent included)
   dispatched **Opus-first**? `--tier standard` -> `scripts/dispatch-worker.mjs`
   (Claude Code pinned to `claude-opus-5-5`, never `--fallback-model`); no
   `--tier security-adjacent` pre-routing. Did any dispatch exit
   `42` with a `.kovo-handoff.json`? **Spawn a Gemini Neon worker on that
   preserved worktree now, citing that run's `exit=42` `log=` path and
   `.kovo-handoff.json` path in its brief** — any other `gemini-*` spawn for
   an implementation stream is banned (the hard ban; counted as
   `unjustified_gemini_spawns`) **(tertiary: `opencode run -m
   opencode-go/deepseek-v4.1-flash --auto --archived`).** Are kernel diffs
   reviewed by a **fresh independent Claude `opus` session** (`--mode review`,
   `Reviewed-by: claude-opus-5-5 <bypass-case-id>`; same-family allowed),
   synchronously or post-merge via `Post-review: pending <review-id>`?
5b. Am I about to spawn a native `self` subagent for a standard/non-security coding task (UI, CLI, scripts, tests, docs, refactors)? **Stop — route it to Claude Code `opus` via `scripts/dispatch-worker.mjs` instead.**
5c. Am I on `gemini-4-neon-medium` with routine native helpers on `Model: inherit` (never `flash`)? Is this an hourly architecture review, roadmap/priority/backlog decision, security-adjacent triage, hard-to-reverse design call, or a user "think hard"? **Spawn a one-shot Neon High consult (`swarm(action="add", model="gemini-4-neon-high", workspace="inherit", name="consult-neon")`, read-only) with a self-contained <= ~30K-token summaries-only brief, then kill it once it answers** — never `swarm(action="model")` the coordinator itself to High.
6. Is any clean, completed branch ready to merge (and is the main checkout
   free)? **Merge, gate, and kill the worker now** — several ready branches go
   through one `merge-queue-daemon.mjs --once` merge train (pace rule 5). Any
   kernel merge on `Post-review: pending`? **Start its Red-Blue loop now**
   (pace rule 2).
7. Are all active streams running? **Park with `swarm_wait(since=<last_seq>)`
   as the only call (B1); speak to the user only on a merge, failure, decision
   needed, `exit 42` handoff, or user blocker (B2).** Parallel dispatches go
   out as one `scripts/run-batch.mjs` background task; trust its summary lines
   and skip log files unless a job failed or exited `42` (A1/A2).
8. Did I just make or accept a meaningful decision? **Emit a
   `DECISION: <what> — <why>` line (M1).** Unsure what was decided or asked, or
   just resumed after compaction? **Read `handoff.md` + the `history.md` tail
   and/or run `agy-recall.mjs --room <room> "<query>"` before acting or
   re-asking Will (M2).** Pino asked for a handoff? **Write it now and reply
   exactly `HANDOFF-READY` (M3).**
