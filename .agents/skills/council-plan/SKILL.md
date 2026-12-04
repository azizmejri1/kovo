---
name: council-plan
description: >-
  Run a parallel 4-seat frontier architecture council on a hard engineering or
  design problem — by default 100% Claude Code (2 Claude Opus 5.5 + 2 Claude
  Fable 5.2 seats, each with a distinct lens) dispatched as ONE
  `scripts/kovo-dispatch.mjs --batch … --mode research` call across the
  local + kovo-worker-1 pool — then triangulate the four independent proposals
  into one bold, falsifiable, phased architecture blueprint artifact. Use when
  the user asks for "council-plan", a multi-model architecture consultation,
  triangulating Opus + Fable (or Carbon / Neon when explicitly requested), or
  bold first-principles redesign proposals.
---

# Council Plan — 4-Seat Frontier Architecture Triangulation

Use this skill when a problem is too fundamental for point patches and deserves
**four independent, read-only architectural proposals**, triangulated into a
single decisive, falsifiable engineering blueprint.

## The 4-Seat Council (default: 100% Claude Code, zero swarm quota)

Every seat reads the **same shared brief** through a **different lens**. Two
model families-of-thought (Opus + Fable) × two lenses each = four independent
proposals, all pinned by the `dispatch-worker.mjs` no-fallback watchdog.

| Seat (stream) | Model (`--model`) | Lens |
| :--- | :--- | :--- |
| **1. `c<N>-opus-forensics`** | `opus` → `claude-opus-5-5` | Deep codebase forensics: exact `file:line` failure chains, LOC-neutral deletion ledgers, concrete phase gates. |
| **2. `c<N>-opus-firstprinciples`** | `opus` → `claude-opus-5-5` | First-principles abstractions, impossibility proofs, minimal orthogonal primitives, anti-overfitting evaluation design. |
| **3. `c<N>-fable-systems`** | `fable` → `claude-fable-5-2` | Systems architecture: already-built but unwired primitives, concurrency / plumbing seams, end-to-end execution pipelines. |
| **4. `c<N>-fable-invariants`** | `fable` → `claude-fable-5-2` | High-clarity mental models, formal invariants, crisp coverage metrics, stripping accidental complexity. |

- **Gemini seats only on explicit request.** Use Gemini 4 Carbon / Neon seats
  ONLY when the user explicitly asks for them (see *Optional Gemini seats*
  below). Otherwise never spend native swarm quota on a council.
- If the user requests a subset or substitute model, adapt the seats while
  keeping at least two distinct models (`opus` + `fable` by default).

---

## Anti-Debt Protocol (canonical planning spec)

Operator-approved (`ANTI-DEBT-PROTOCOL: a`). Clean blueprints decay in two ways
during multi-stream execution. **Hollow wiring** is a primitive that is
unit-tested against mocks but never reached from a real entrypoint. **Flag
rot** is a default-OFF dual path left on `main`. Both come from edges that fall
into the lease gap between two streams. This skill owns the planning
artifacts. The execution lifecycle and exit gate live in [`room-manager` §6 *Anti-Debt Protocol execution*](../room-manager/SKILL.md#anti-debt-protocol-execution),
and the full-speed dispatch pattern lives in [`max-throughput` §6](../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed).

**1. Seam-Edge Table (mandatory in every seat proposal AND every blueprint).**

| Edge ID | Producer (file:fn) | Consumer (file:fn) | Real Production Entrypoint (cli/execution/engine) | Live-Trace Counter > 0 Assertion | Owning Stream |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `E1` | `src/server/<dir>/a.ts:emitFoo` | `src/server/<dir>/b.ts:consumeFoo` | `execution` | `<counter>` `> 0` in the real loopback trace | `<wave>-foo-wiring` |

- **One row per hop** that crosses a stream lease or a box in the architecture
  diagram (call, event, persisted record, tool/schema/prompt contract).
- **Exactly one owning stream per edge.** The owner writes the consumer-side
  wiring and the live-trace assertion. `A/B`, `shared`, `tbd`, or a blank owner
  is a defect. A cross-lease edge goes to one side (usually the consumer) or to
  a dedicated wiring stream, and never stays in the gap.
- **Trace to a real production entrypoint.** The entrypoint is `cli`
  (`kovo-bench` / CLI command), `execution` (a real `Execution` run), or
  `engine` (a default pipeline stage). A primitive that is reachable only from
  unit tests or mocks is unwired, and the blueprint is incomplete.
- **The live-trace assertion is a named counter or event** that the real
  end-to-end loopback trace asserts `> 0`. A mocked unit assertion does not
  count.

**2. Legacy Dual Paths Deleted in Same Cutover (mandatory list).** Each legacy
module, path, or flag the design replaces gets a row naming it, its deleting
stream, and the cutover merge that removes it. The target is zero default-OFF
pipeline feature flags on `main`. A "keep legacy behind a flag for now" row is
a blueprint defect, not a phase.

**3. Completeness check.** A blueprint is complete only when:
- every diagram arrow that crosses a stream boundary has a Seam-Edge row;
- every new primitive is a Producer in at least one row with a real entrypoint;
- every owner is a named stream in the phase plan;
- every replaced path has a deletion row.

---

## Step-by-Step Procedure

### Step 1 — Write One Grounded, Shared Brief + 4 Lens Briefs
Create `<artifactDir>/scratch/council-brief-<slug>.md` (keep it **<= 120 lines**) containing:
1. **The Problem & Empirical Baseline:** Exact observed symptoms, metrics, spend/latency/recall numbers, and why incremental tweaks failed.
2. **Hard Invariants & Constraints:** Safety/zero-FP rules, review lanes, file-size/complexity budgets, and a **polyglot / anti-overfitting check** (state explicitly if the solution must generalize beyond one language, framework, or benchmark).
3. **Key Codebase Anchors:** Repo-relative paths + key subsystems/directories to inspect read-only (never dump raw logs or massive files). Seats read the tree at the dispatcher's `HEAD`.
4. **Forced Output Contract (all 4 seats answer the exact same 6 sections):**
   - Root structural diagnosis (with exact `file:line` evidence)
   - Core paradigm shift & replacement architecture (with diagram)
   - Top 5–6 boldest concrete moves ranked by impact ÷ effort (**including exact legacy modules/hacks to DELETE**)
   - Phased rollout plan (Phase 1 immediate unblocks → Phase 2 core leap → Phase 3 moonshot)
   - Falsifiable milestone gates & held-out evaluation criteria
   - **Seam-Edge Table + Legacy Dual Paths Deleted in Same Cutover** ([Anti-Debt Protocol](#anti-debt-protocol-canonical-planning-spec); paste its exact table header into the brief)
5. **Filter-Hygiene Rule:** Frame the brief in neutral systems-engineering / defensive-QA / software-architecture terms — zero raw exploit strings, zero secrets, zero raw debug dumps — so every seat engages at full depth without spurious safety stops.

Then write one prompt file per seat, `scratch/council-<slug>-<seat>.prompt.md`
= a 2–3 line **lens header** (the seat's lens from the table, plus "answer
independently; you will not see other seats' drafts") followed by the shared
brief verbatim. Each prompt file must stay <= 48 KB (the dispatcher fails fast
above that — point at files instead of pasting them).

---

### Step 2 — Dispatch All 4 Seats as ONE Read-Only Batch
Write `scratch/council-<slug>.jobs.json` (pure data; relative paths resolve
against the manifest's directory):

```json
[
  { "stream": "c7-opus-forensics",        "model": "opus",  "mode": "research", "promptFile": "council-<slug>-opus-forensics.prompt.md",        "out": "council-<slug>-opus-forensics.md" },
  { "stream": "c7-opus-firstprinciples",  "model": "opus",  "mode": "research", "promptFile": "council-<slug>-opus-firstprinciples.prompt.md",  "out": "council-<slug>-opus-firstprinciples.md" },
  { "stream": "c7-fable-systems",         "model": "fable", "mode": "research", "promptFile": "council-<slug>-fable-systems.prompt.md",         "out": "council-<slug>-fable-systems.md" },
  { "stream": "c7-fable-invariants",      "model": "fable", "mode": "research", "promptFile": "council-<slug>-fable-invariants.prompt.md",      "out": "council-<slug>-fable-invariants.md" }
]
```

Launch it as **one** background task from the repo checkout
(`WaitMsBeforeAsync: 500`):

```bash
node scripts/kovo-dispatch.mjs --batch "<artifactDir>/scratch/council-<slug>.jobs.json" --timeout-sec 3600
```

- `scripts/kovo-dispatch.mjs` places each seat through `scripts/pool-scheduler.mjs`
  on the node with the most headroom (`local` vs `kovo-worker-1`), runs it
  read-only (`--safe-mode --tools "Read,Grep,Glob"`, no commits), and writes the
  seat's final result text to its `out` path **locally**, even when the seat ran
  on the remote box. No hand-written `claude -p`, SSH, scp, or `.result`
  extraction snippets.
- `--dry-run` prints the full plan (placement candidates, pinned models, `out`
  paths) without spawning anything. Use it once if unsure.
- The batch exits once with one table
  (`STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG`) headed by
  `[kovo-dispatch] DONE exit=<n> …`. Trust it; read seat logs only for a
  non-zero row.
- Never pass `--fallback-model`, never `--auto-merge` (research seats produce no
  branch), never let one seat read another's draft.

**Model pinning & provenance (automatic):** each seat runs under the
`dispatch-worker.mjs` watchdog pinned to its `expectedModel`
(`claude-opus-5-5` / `claude-fable-5-2`). Any downgrade, foreign model frame,
`safety_stops > 0`, or fallback credit kills the seat and exits `42` (no `out`
file is written). A clean row therefore proves the seat's model. Record the
models from the table in the blueprint's provenance header.

**Handling failures:**
- Transient CLI / gateway errors (e.g. `fable` `503` capacity) are retried once
  automatically by `dispatch-worker.mjs`. If a seat still fails, re-dispatch
  **only that seat** (single-job form, same `--model`/`--mode`/`--out`) after
  the other seats finish.
- A seat exiting `42` (content-safety stop / model mismatch): retry **once**
  with a strictly neutral architecture-only lens brief (no security jargon). If
  it stops again, run the council with the remaining seats and say so honestly
  in the provenance header (never claim a model authored output it didn't
  produce).

#### Optional Gemini seats (ONLY when the user explicitly asks)
When the user explicitly requests Gemini 4 Carbon High / Neon XHigh seats,
swap them in for one Opus and one Fable seat (keep the lens mapping:
Carbon ← forensics, Neon ← systems):
- **Active `/swarm` session:** `swarm(action="add", workspace="inherit",
  name="c<N>-carbon" | "c<N>-neon", model="gemini-4-carbon-high" |
  "gemini-4-neon-xhigh" (fallback `gemini-4-neon-high`), brief=...)`, pointing
  at the seat's prompt file and its unique `scratch/` output path. Read-only
  `c*-carbon` / `c*-neon` seats are the only Gemini spawns the room HARD BAN
  allows without `exit=42` proof.
- **Normal session:** `invoke_subagent(TypeName="research", ...)` (or an
  available Gemini CLI model), never `swarm` unprompted.
- The remaining Claude seats still go through ONE `kovo-dispatch.mjs --batch`.

---

### Step 3 — Collect, Verify & Clean Up
1. Wait reactively for the batch's single wakeup (never poll in a loop). If
   Gemini swarm seats were requested, use `swarm_wait` for them and kill each
   with `swarm(action="kill", name="c<N>-<seat>")` as soon as its file lands
   (never kill a standing `monitor`).
2. Read all 4 proposal files in parallel with `read_file`. Spot-check any
   surprising `file:line` claims if two seats disagree on codebase facts.

---

### Step 4 — Triangulate Into One Flagship Blueprint Artifact
Write `<artifactDir>/<slug>-architecture.md` with `ArtifactMetadata: { UserFacing: true, RequestFeedback: true, Summary: ... }`.

**Do NOT concatenate 4 essays — synthesize aggressively:**
1. **Provenance Header:** Link all 4 raw proposals in `scratch/` and note exact models (from the `[kovo-dispatch] DONE` table; any retry, missing seat, or caveat stated honestly).
2. **Executive Diagnosis:** Distill the convergent root causes with verified `file:line` evidence.
3. **Triangulation Matrix (Table):** Rows = core architectural pillars; columns = the 4 seats and **Triangulated Decision** — calling out unanimous convergence, unique catches from individual seats, same-model-different-lens vs. cross-model agreement, and how tensions/disagreements were resolved.
4. **Empirical / Ground-Truth Cross-Check (High-Leverage Step!):** If real bugs, user traces, production incidents, or benchmark failures exist, map each concrete example against the proposed moves. This step routinely catches critical blind spots that *all four* theoretical proposals missed!
5. **Architecture Diagram (`mermaid`):** One clean `flowchart LR` showing the replacement system end-to-end.
6. **Top 5–6 Ranked Concrete Moves:** Exact modules to create/edit **AND** exact legacy paths/hacks to **delete** (striving for net complexity reduction), plus explicit safety/review gates.
7. **Generalization & Anti-Overfitting Check:** Verify the design doesn't overindex on one language/framework/app, and define a held-out evaluation set.
8. **Phased Rollout & Falsifiable Gates:** Phase 1 (quick structural unblocks), Phase 2 (core leap), Phase 3 (moonshot), each with hard numeric exit criteria.
9. **Seam-Edge Table + Legacy Dual Paths Deleted in Same Cutover:** Merge and de-duplicate the seats' tables into one, resolving every owner conflict to a single stream from item 8. Then run the [completeness check](#anti-debt-protocol-canonical-planning-spec). Any gap means the blueprint is still a draft.

---

### Step 5 — Deliver Concisely to the User
- Link the blueprint artifact (`file://`) and the 4 raw proposals (`scratch/`).
- **Do NOT re-summarize the entire artifact** — highlight only the 2–3 sharpest convergent insights, any ground-truth surprises, and the key decision needed to start Phase 1.
- Present one clean, unambiguous next-step choice (e.g., start Phase 1 parallel streams — dispatched as one `kovo-dispatch.mjs --batch` whose streams are the Seam-Edge owners — adjust scope, or dig into a specific phase).
