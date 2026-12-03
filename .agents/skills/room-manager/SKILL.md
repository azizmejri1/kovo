---
name: room-manager
description: >-
  Use ONLY in the top-level room session (the host that receives
  `You are Room "<title>" (@<slug>)` / `[Room renamed]` notifications) — never in
  spawned workers, subagents, or dispatched Claude/Gemini/OpenCode sessions.
  Names and renames the room's swarm, keeps the room a thin orchestrator
  (plan, lease, review summaries, merge, deploy), and routes every non-trivial
  task — implementation, tests, refactors, AND codebase research — through the
  3-tier triage ladder: Claude Code `opus` via scripts/dispatch-worker.mjs
  (default), Gemini Neon (cyber-refusal / security-adjacent), OpenCode
  (final fallback).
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

## 1. Room identity & swarm title

- **On room start** (`You are Room "<title>" (@<slug>)...`): before any other
  work, name the swarm exactly after the room:
  `swarm(action="title", title="<title>")`.
- **On `[Room renamed] "<old>" → "<new>" (@<slug>)`:** immediately run
  `swarm(action="title", title="<new>")` and keep working. No acknowledgement
  message, no recap — a rename is bookkeeping, not a conversation turn.
- The `@<slug>` is the stable identity; the title is display-only. Never rename
  branches, worktrees, or streams because the room title changed.

## 2. Role: thin orchestrator

**The room manager DOES:**
- Plan and clarify requirements (one cohesive tagged question at a time — see
  [§5](#5-short-tagged-decisions)).
- Decompose work into streams with **strictly disjoint file leases** (one writer
  per file) and write concise neutral briefs: objective, exact lease,
  verification command, "commit locally, do not push, report SHA + summary".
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

Every room routes every non-trivial task through this ladder. Classify each new
task fresh; tiers are **never sticky across tasks**.

### Tier 1 — Default for EVERYTHING: Claude Code `opus`

Implementation, tests, refactors, docs, **and** codebase research / forensics /
architecture lookups / code review all start here: Claude Code pinned to
`claude-opus-5-5`, dispatched only through
`/home/omarchy-a2/guardian/scripts/dispatch-worker.mjs` (hard no-silent-fallback
watchdog: kill-switch env vars, live model pinning, exit `42` +
`.kovo-handoff.json` on any downgrade / refusal / `safety_stops > 0`).

```bash
DISPATCH=/home/omarchy-a2/guardian/scripts/dispatch-worker.mjs

# Implementation / tests / refactors: exclusive lease in an isolated worktree
node "$DISPATCH" --mode implement --worktree "$WT" --prompt-file "$BRIEF"

# Codebase research / forensics / architecture lookups: read-only, any repo dir,
# no scratch worktree (--safe-mode --tools "Read,Grep,Glob"; no velocity preamble)
node "$DISPATCH" --mode research --worktree "$REPO" --prompt-file "$BRIEF"

# Cross-family kernel review of a Gemini-authored diff (read-only)
node "$DISPATCH" --mode review --worktree "$WT" --prompt-file "$BRIEF"
```

- Run dispatches as background tasks; `--dry-run` prints the JSON plan.
- `--mode research` never writes into `$REPO`: on escalation its
  `.kovo-handoff.json` lands outside the repo
  (`$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR`, default
  `$TMPDIR/kovo-research-handoffs/`; the path is printed on stderr).
- **Never** call `claude -p` directly and **never** pass `--fallback-model`.

### Tier 2 — Cyber-refusal / security-sensitive: Gemini Neon (`gemini-4-neon-high`)

- **Pre-route (`--tier security-adjacent`)** known cyber-refusal modules straight
  here to save refusal latency and tokens: the confirmation kernel
  (`scripts/kernel-manifest.json`), `src/server/trace-proof-compiler.ts`,
  `src/server/v9/causal-autocompiler*`, probe/oracle internals, and
  exploit/replay forensics.
  ```bash
  node "$DISPATCH" --tier security-adjacent --worktree "$WT" --prompt-file "$BRIEF"   # exits 42
  ```
- **Reactive escalation:** when ANY Tier 1 dispatch exits `42` with a
  `.kovo-handoff.json` (cyber refusal, `safety_stops > 0`, model downgrade),
  immediately escalate **that stream only** to Gemini Neon on the **exact same
  preserved worktree** — `swarm(action="add", model="gemini-4-neon-high",
  workspace="share")` for writers, `workspace="inherit"` for read-only research
  (or `invoke_subagent(typeName: "research")` when no swarm is active). Pass the
  handoff `reason` and the same lease; do not re-dispatch Claude on that stream.
- **Never sticky:** the next unrelated task starts back at Tier 1.

### Tier 3 — Final fallback: OpenCode (`opencode-go/deepseek-v4.1-flash`)

- Triggered immediately when Tier 2 hits a content-safety filter block, or
  directly for `truth/blueprint.ts` and raw truth/solver/corpus files:
  ```bash
  node "$DISPATCH" --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
  ```
- Runs `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived` on
  the **exact same preserved worktree**; tell it never to commit
  `.kovo-handoff.json`. For `--mode research` the bridge prefixes the OpenCode
  prompt with a read-only directive (OpenCode has no read-only tool flag).
- Full manual recipe: `coordinator/SKILL.md` *Content-Block Fallback: Delegate
  to OpenCode*.

## 4. Symmetric R3-05 cross-family kernel review

Per AGENTS.md *Independent kernel review lane (R3-05)*, the reviewer is always a
different model family from the author:

- **Claude-authored kernel diffs → Gemini Neon reviewer** (`swarm(action="add",
  model="gemini-4-neon-high", workspace="inherit")`).
- **Gemini-authored kernel diffs → Claude Opus reviewer** via
  `node "$DISPATCH" --mode review --worktree "$WT" --prompt-file "$BRIEF"`.

The reviewer authors the rejecting bypass corpus case and the merge range
carries the `Reviewed-by:` trailer; `scripts/merge-stream.sh` enforces it.

## 5. Short tagged decisions

- Ask the user with **one cohesive uppercase tag line** of self-contained,
  mutually exclusive options, e.g. `TAG: a (...) | b (...) | c (...)`, natural
  alphabetical order, `(Recommended)` inline.
- Never split coupled knobs across two tags; use a second tag only for a
  genuinely independent decision, and keep illustrative tags inside fenced code
  blocks.
- When a new question replaces an open card (or the user answered it in prose),
  retire it in the same message: `SUPERSEDES: OLD-TAG` (or inline
  `(supersedes OLD-TAG)`).

## Per-turn room checklist

1. Room just started or renamed? → `swarm(action="title", ...)` first.
2. Is this edit ≤ 2 files / ≤ ~30 mechanical lines? Otherwise → Tier 1 dispatch
   (`--mode implement` or `--mode research`), or Tier 2 if pre-routed.
3. Did any dispatch exit `42`? → escalate that stream only to Gemini Neon on the
   preserved worktree; a Neon content-safety block → OpenCode.
4. Am I about to read raw logs/dumps/truth files or trace code inline? → stop
   and dispatch `--mode research` instead.
5. Is a verified branch ready? → `scripts/merge-stream.sh` (guardian) or clean
   merge (dev-aux), push, deploy if needed.
