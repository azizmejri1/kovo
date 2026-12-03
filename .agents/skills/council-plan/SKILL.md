---
name: council-plan
description: >-
  Run a parallel 4-model frontier architecture council (Gemini 4 Carbon High,
  Gemini 4 Neon XHigh, Claude Opus 5.5 High, and Claude Fable 5.2) on a hard
  engineering or design problem, then triangulate all four independent proposals
  into one bold, falsifiable, phased architecture blueprint artifact. Use when
  the user asks for "council-plan", a multi-model architecture consultation,
  triangulating Carbon + Neon + Opus + Fable, or bold first-principles redesign
  proposals.
---

# Council Plan — 4-Model Frontier Architecture Triangulation

Use this skill when a problem is too fundamental for point patches and deserves
**four independent, read-only architectural proposals** from distinct frontier
models, triangulated into a single decisive, falsifiable engineering blueprint.

## The 4-Member Council

| Seat | Model | Role & Strength |
| :--- | :--- | :--- |
| **1. Carbon** | `gemini-4-carbon-high` | Deep codebase forensics, exact file:line failure chains, LOC-neutral deletion ledgers, concrete phase gates. |
| **2. Neon** | `gemini-4-neon-xhigh` *(fallback: `gemini-4-neon-high`)* | Systems architecture, spotting already-built unwired primitives, concurrency/plumbing seams, end-to-end execution pipelines. |
| **3. Opus** | `claude-opus-5-5-high` / `claude -p --model opus` | First-principles abstractions, mathematical impossibility proofs, minimal orthogonal primitives, anti-overfitting evaluation design. |
| **4. Fable** | `claude -p --model fable` | High-clarity mental models, formal invariants, crisp coverage metrics, stripping away accidental complexity. |

*(If the user requests a subset or substitute model, adapt the seats while keeping at least two distinct model families.)*

---

## Step-by-Step Procedure

### Step 1 — Write One Grounded, Shared Brief
Create `<artifactDir>/scratch/council-brief-<slug>.md` (keep it **<= 120 lines**) containing:
1. **The Problem & Empirical Baseline:** Exact observed symptoms, metrics, spend/latency/recall numbers, and why incremental tweaks failed.
2. **Hard Invariants & Constraints:** Safety/zero-FP rules, review lanes, file-size/complexity budgets, and a **polyglot / anti-overfitting check** (state explicitly if the solution must generalize beyond one language, framework, or benchmark).
3. **Key Codebase Anchors:** Repo path + key subsystems/directories to inspect read-only (never dump raw logs or massive files).
4. **Forced Output Contract (all 4 seats answer the exact same 5 sections):**
   - Root structural diagnosis (with exact `file:line` evidence)
   - Core paradigm shift & replacement architecture (with diagram)
   - Top 5–6 boldest concrete moves ranked by impact ÷ effort (**including exact legacy modules/hacks to DELETE**)
   - Phased rollout plan (Phase 1 immediate unblocks → Phase 2 core leap → Phase 3 moonshot)
   - Falsifiable milestone gates & held-out evaluation criteria
5. **Filter-Hygiene Rule:** Frame the brief in neutral systems-engineering / defensive-QA / software-architecture terms — zero raw exploit strings, zero secrets, zero raw debug dumps — so every seat engages at full depth without spurious safety stops.

---

### Step 2 — Dispatch All 4 Seats in Parallel (Strictly Read-Only)
All four members work **independently** (never let one read another's draft) and **read-only** (never edit repo files). Each writes to `<artifactDir>/scratch/council-<slug>-<seat>.md` (target ~100–200 dense lines).

**Mode A — Active `/swarm` session** *(only if this conversation already has an active swarm or the user invoked `/swarm`)*:
1. Check `swarm(action="models", all=true)` if unsure of exact model IDs.
2. Spawn **Carbon**, **Neon**, and **Opus** concurrently via `swarm(action="add", workspace="inherit", name="council-<seat>", model="...", brief=...)` pointing each at `council-brief-<slug>.md` and its unique output path in `scratch/`, asking each to post a 5-bullet summary mentioning `@coordinator` when done.
3. Spawn **Fable** concurrently as a background `run_command` (`WaitMsBeforeAsync: 500`, `NotificationTimeoutSeconds: 600`):
   ```bash
   cd <repo> && claude -p --model fable --no-session-persistence \
     --tools "Read,Grep,Glob" --output-format json \
     < "<artifactDir>/scratch/council-brief-<slug>.md" \
     > "<artifactDir>/scratch/council-<slug>-fable.raw.json"
   ```
   *(Never pass `--fallback-model`. Extract `.result` to `council-<slug>-fable.md` and inspect `.modelUsage` + `.safety_stops` via a tiny `python3 -c` snippet.)*

**Mode B — Normal (non-swarm) session** *(never call `swarm` unprompted)*:
- Run **Opus** and **Fable** via parallel background `run_command` (`claude -p --model opus ...` and `claude -p --model fable ...`, read-only `--tools "Read,Grep,Glob"`).
- Run **Carbon** and **Neon** via parallel `invoke_subagent(TypeName="research", ...)` (or available Gemini CLI models if configured).

**Handling Transient Failures & Provenance Honesty:**
- If `fable` hits transient `503` gateway capacity during heavy parallel load, wait briefly and retry once after other parallel jobs calm down.
- If any seat hits a content-safety stop or unexpected model fallback (e.g., `modelUsage` shows a different model or `safety_stops > 0`), retry **once** with a strictly neutral architecture-only brief (no security jargon). Always record **honest provenance** in the final blueprint (never claim a model authored output it didn't produce).

---

### Step 3 — Collect, Verify & Clean Up
1. Wait reactively (never poll in a loop; use `swarm_wait` if swarm workers are active, otherwise end turn for background-task wakeup).
2. As soon as swarm council workers finish and write their files, kill them with `swarm(action="kill", name="council-<seat>")` (never kill a standing `monitor`).
3. Read all 4 proposal files in parallel with `read_file`. Spot-check any surprising `file:line` claims if two models disagree on codebase facts.

---

### Step 4 — Triangulate Into One Flagship Blueprint Artifact
Write `<artifactDir>/<slug>-architecture.md` with `ArtifactMetadata: { UserFacing: true, RequestFeedback: true, Summary: ... }`.

**Do NOT concatenate 4 essays — synthesize aggressively:**
1. **Provenance Header:** Link all 4 raw proposals in `scratch/` and note exact models (and any fallback/caveat honestly).
2. **Executive Diagnosis:** Distill the convergent root causes with verified `file:line` evidence.
3. **Triangulation Matrix (Table):** Rows = core architectural pillars; columns = Carbon, Neon, Opus, Fable, and **Triangulated Decision** — calling out unanimous convergence, unique catches from individual seats, and how tensions/disagreements were resolved.
4. **Empirical / Ground-Truth Cross-Check (High-Leverage Step!):** If real bugs, user traces, production incidents, or benchmark failures exist, map each concrete example against the proposed moves. This step routinely catches critical blind spots that *all four* theoretical proposals missed!
5. **Architecture Diagram (`mermaid`):** One clean `flowchart LR` showing the replacement system end-to-end.
6. **Top 5–6 Ranked Concrete Moves:** Exact modules to create/edit **AND** exact legacy paths/hacks to **delete** (striving for net complexity reduction), plus explicit safety/review gates.
7. **Generalization & Anti-Overfitting Check:** Verify the design doesn't overindex on one language/framework/app, and define a held-out evaluation set.
8. **Phased Rollout & Falsifiable Gates:** Phase 1 (quick structural unblocks), Phase 2 (core leap), Phase 3 (moonshot), each with hard numeric exit criteria.

---

### Step 5 — Deliver Concisely to the User
- Link the blueprint artifact (`file://`) and the 4 raw proposals (`scratch/`).
- **Do NOT re-summarize the entire artifact** — highlight only the 2–3 sharpest convergent insights, any ground-truth surprises, and the key decision needed to start Phase 1.
- Present one clean, unambiguous next-step choice (e.g., start Phase 1 parallel streams, adjust scope, or dig into a specific phase).
