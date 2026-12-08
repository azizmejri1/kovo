---
name: council-plan
description: >-
  Run a parallel 4-seat, 4-distinct-model, 3-model-family frontier architecture
  council on a hard engineering or design problem — 1 Claude Opus 5.5
  (`c<N>-opus`) + 1 Claude Fable 5.2 (`c<N>-fable`) seat dispatched as ONE
  `scripts/kovo-dispatch.mjs --batch … --mode research` call across the
  local + kovo-worker-1 pool, PLUS 1 Gemini 4 Carbon High (`c<N>-carbon`) +
  1 Gemini 4 Neon XHigh (`c<N>-neon`) read-only seat spawned in parallel on
  EVERY council, unconditionally and regardless of Gemini swarm quota. Every
  seat gets the SAME full-problem data, anchors, invariants and 6-section
  contract (never sharded by subsystem; model-family framing register);
  recall councils are auto-triggered and grounded by the `$0`
  `scripts/recall-death-map.mjs` funnel table; then triangulate the four independent proposals into one bold,
  falsifiable, parallel-DAG architecture blueprint artifact designed for
  aggressive all-at-once execution (never conservative multi-phase gating). Use when the user asks
  for "council-plan", a multi-model architecture consultation, triangulating
  Opus + Fable + Carbon + Neon, or bold first-principles redesign proposals.
---

# Council Plan — 4-Seat, 4-Model, 3-Family Frontier Architecture Triangulation

Use this skill when a problem is too fundamental for point patches and deserves
**four independent, read-only architectural proposals** from four distinct
models across three model families, triangulated into a single decisive,
falsifiable engineering blueprint.

## The 4-Seat Council (1 Opus + 1 Fable + 1 Gemini Carbon + 1 Gemini Neon)

Every seat reads the **same full-problem brief** (identical data, anchors,
invariants and output contract; [model-family framing register](#3-dual-register-framing-by-model-family-operator-directive))
through a **different lens**. Exactly **one seat per model** — never duplicate 2× Opus or
2× Fable seats: one Claude Opus, one Claude Fable, one Gemini 4 Carbon and one
Gemini 4 Neon seat = four independent proposals from four distinct models in
three model families. The two Claude seats are pinned by the
`dispatch-worker.mjs` no-fallback watchdog; the two Gemini seats are pinned by
their explicit swarm `model=`.

| Seat (stream) | Model (`--model`) | Lens |
| :--- | :--- | :--- |
| **1. `c<N>-opus`** | `opus` → `claude-opus-5-5` | Deep codebase forensics & first principles: exact `file:line` failure chains, first-principles abstractions, LOC-neutral deletion ledgers, concrete gates. |
| **2. `c<N>-fable`** | `fable` → `claude-fable-5-2` | Systems architecture & invariants: already-built but unwired primitives, formal invariants, crisp coverage metrics, stripping accidental complexity. |
| **3. `c<N>-carbon`** | `gemini-4-carbon-high` (Gemini 4 Carbon High) | Cross-family forensics & falsification: independently re-derive the failure chains with exact `file:line` evidence, surface hidden coupling and blind spots, name the cheapest falsifying experiment for each move. |
| **4. `c<N>-neon`** | `gemini-4-neon-xhigh` (fallback `gemini-4-neon-high`) | Cross-family systems & cutover: end-to-end pipeline plumbing, operational / concurrency risk, migration sequencing and legacy-path deletion order. |

- **One seat per model, no duplicates.** Never seat a second Opus or Fable
  seat (or a second Gemini seat) to add a lens; four distinct models answering
  the same brief give real cross-model triangulation, while same-model seats
  mostly echo each other.
- **Carbon + Neon seats are ALWAYS seated, regardless of quota** (operator
  directive). Every council spawns `c<N>-carbon` and `c<N>-neon` in parallel
  with the Claude batch ([Step 2b](#step-2b--always-spawn-the-2-gemini-seats-in-parallel)).
  Never skip, defer, or swap them out to save Gemini swarm quota; low or
  "tight" quota is not a reason to run a Claude-only council. A Gemini seat is
  dropped only when its spawn actually fails after one retry, and the
  provenance header must say so.
- If the user explicitly requests a subset or substitute model, adapt the
  Claude seats while keeping two distinct Claude models (`opus` + `fable` by
  default). Only an explicit user request removes the Carbon / Neon seats.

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

## Recall-Council Loop (operator-approved, `COUNCIL-CADENCE: a`)

Recall councils are **data-triggered and data-grounded**, never vibe-scheduled.
Four rules, all binding:

### 1. Objective Recall-Council Triggers

Automatically queue a fresh `council-plan` after every certified wave (or
mid-wave, the moment the signal appears) when ANY of these fire:

| Trigger | Source | Condition |
| :--- | :--- | :--- |
| `FUNNEL_CLIFF` | `scripts/recall-death-map.mjs` | `confirmed === 0` AND (`agentic2xxRate < 0.25` OR `pairedActionRatio < 0.5` OR any single rejection `reasonCode` `count >= 10`) on any target |
| `LOW_CONVERSION` | `recall-death-map.mjs --ub-json` | `ubCeiling > confirmed` (the `$0` verifier ceiling proves recall is being lost upstream of the kernel) — queue when it persists across a wave |
| Repeat-patch tripwire | `scripts/parallel-pulse.sh` | `ESCALATE ARCHITECTURE MOVE` fired on a subsystem **without** a `>= +2` live confirmed lift since the last council |
| Post-wave recall plateau | certified wave scorecard | recall `< 50%` after a certified wave |

The council brief targets the death-map's `RANKED_BOTTLENECK` (the `#1`
highest-leverage funnel cliff across all scanned targets), not the most recent
anecdote.

### 2. Mandatory 60-Second `$0` Pre-Council Death-Map

Before authoring ANY recall council brief, run (zero LLM, read-only, secret-free):

```bash
node scripts/recall-death-map.mjs --runs-dir <latest-warm-farm-runs-dir> \
  --ub-json <oracle-upper-bound-scorecard.json> --markdown
```

(`--sqlite <name>=<path>` adds explicit DBs; `--json` emits the machine form.)
Embed the resulting <= 40-line structured funnel table + `Triggers` block
**verbatim** in Section 1 (*Problem & Empirical Baseline*) of the brief so all
4 seats argue from the same hard empirical data. A recall brief without the
death-map table is a draft — do not dispatch it.

### 3. Dual-Register Framing by Model Family (Operator Directive)

The **empirical baseline table, codebase anchors, hard invariants, and forced
6-section output contract stay 100% byte-identical across all 4 seats.** Only
the short narrative wrapper around them (problem framing + lens header) is
written in two parallel register variants:

| Seats | Register of the narrative wrapper |
| :--- | :--- |
| **Gemini** (`c<N>-carbon`, `c<N>-neon`) | Full **world-class security-researcher framing**: adversarial workflow analysis, authorization-boundary testing, chained logic flaws, real-world attacker mindset, proxy-driven (Burp-style) request workflows. |
| **Claude** (`c<N>-opus`, `c<N>-fable`) | Clean **general systems-engineering / automated multi-tenant QA & HTTP contract verification** terminology (role-matrix contract checks, control vs. variant differential requests, tenant-isolation invariants) — no pentest/exploit jargon — so Opus 5.5 and Fable 5.2 deliver 4/4 without safeguard stops while solving the exact same architecture problem. |

Both registers keep the [filter-hygiene rule](#step-1--write-one-grounded-full-problem-brief--4-lens-headers):
zero raw probe strings, zero secrets, zero raw debug dumps.

### 4. Zero-Bounce Execution DAG Rule (Anti-`R1` Hollow-Seam Guard)

Never merge unwired Wave-0 producers onto `main` expecting Wave 1 to wire them
— Opus pre-merge review `R1` and `check-unwired` rightly reject hollow seams,
and the bounce costs a full wave.

**Trunk-First, Thin-Cutover (permanent default landing strategy,
`TRUNK-FIRST-POLICY: a`).** Every stream in a blueprint's Dependency DAG MUST
declare an explicit `Landing: main | cutover` destination:

- **`Landing: main` — the default (~80–90% of streams).** Both kinds below
  merge straight to `main` via `kovo-dispatch.mjs --auto-merge` as soon as the
  merged-tree `worker-gate` passes, with zero pipeline feature flags
  (`pipelineFlags == []`) and zero orphan unwired files (`check-unwired` /
  Opus `R1` still apply in full):
  - **prep / refactor slices** — leaf helper extractions, port / type
    extensions, test and gate upgrades that change no default behavior;
  - **additive capabilities / wired vertical slices** that bundle producer +
    real caller in the same stream, reachable on `main` from an existing
    production caller, `kovo-scan-runtime-adapter.ts`,
    `scripts/experiment-smoke.ts`, or `scripts/arena-race.ts`.
- **`Landing: cutover` — thin `agents/c<N>-cutover`, final swap + deletion
  ONLY.** Reserve the integration branch strictly for:
  (a) flipping `Execution` / `RunSession`'s default pipeline path onto the
  already-merged components;
  (b) deleting the replaced legacy dual paths in the same merge, so nothing
  coexists on `main`; and
  (c) certifying Layer 1 + Layer 2 via `scripts/verify-flip-gates.sh` + a live
  warm-farm `0` FP run before fast-forwarding `main` (the R3-05 kernel review
  lane and the merged-tree `worker-gate` + Opus pre-merge review still apply to
  the int → `main` merge).
  Never accumulate 15-stream mega-branches on `agents/c<N>-cutover`: anything
  that can land wired on `main` first does, so the cutover diff stays the swap
  plus the deletions.

The blueprint's DAG ([Step 4](#step-4--triangulate-into-one-flagship-blueprint-artifact)
item 8) records each stream's `Landing:` value; a stream without one is a draft.

This rule and `room-manager` pace rule 6 (aggressive all-at-once) agree:
every disjoint stream still **launches** at once; Trunk-First only decides where
it **lands** (`main` by default, `agents/c<N>-cutover` only for the final swap +
deletion, the one integration-branch name both skills use).

**Zero-Bounce pre-handoff verification (no full-gate loops).** A worker proves
its branch before handoff with targeted `node --test <touched tests>` +
`npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo` +
`bash scripts/worker-gate.sh --preflight` + `bash scripts/sim-gate.sh`, and
NEVER loops the full `scripts/worker-gate.sh`: the single authoritative full
gate runs once, on the merged tree (`merge-stream.sh` / `merge-batch.mjs`; for a
cutover wave, once on `agents/c<N>-cutover`). The same rule lives in
`room-manager` pace rule 7.

**Pre-launch `<= 4–5` file / `<= 12m` slices + split-on-timeout.** Size every
DAG stream BEFORE launch to `<= 4–5` leased files and `<= 12` minutes (one seam,
one milestone). Split an oversized stream at planning time; never launch it and
wait for a 20–25m timeout to split it. Keep only the final default-path swap +
legacy deletion on `agents/c<N>-cutover`. Give every stream a
`"lease": ["<glob>", …]` in the `--dag` manifest — `kovo-dispatch --dag`
rejects concurrent jobs with overlapping lease globs and fails a job whose
own commits leave its lease (`DAG_LEASE_VIOLATION`). The audit counts only the
job's own commits against its merge target, so a rebase onto a newer `main` is
never charged with other streams' work. Auto-maintained ledgers
(`scripts/path-moves.json`, `strict-scope-baseline.json`, `clone-baseline.json`)
pass unless the job sets `"allowLedgers": false`. A stream that hits
`--timeout-sec` (exit `124`) or exits `42` without a new commit is split into
`<= 12m` slices (disjoint leases, or a `dependsOn` chain when they share files),
never re-run whole with a longer timeout. A red merged-tree gate greens via
`node scripts/kovo-dispatch-greening.mjs --gate-log <log> [--opus-json <p0.json>]
--out <dag.json> [--base-ref agents/c<N>-cutover]` (disjoint leased micro-repairs
+ one serialized `ratchet` node), dispatched with `kovo-dispatch.mjs --dag`
(see `room-manager` pace rule 8).

### 5. Mid-Wave Telemetry Checkpoint + Mandatory 4-Lens Seam Audit

- **Mid-wave checkpoint.** When the Wave-0 non-kernel spine streams land, run
  one fast live/cassette checkpoint on the merged tree (the 2–3m single-target
  `kovo-bench --record-cassettes` loop, or `$0` `--playback-cassettes`, plus
  `recall-death-map.mjs`). Feed the measured gaps directly into Wave-1 briefs
  instead of waiting for the end-of-wave cert.
- **The 4-lens seam audit is never optional.** Green per-stream `worker-gate.sh`
  runs do not prove that the seams are wired. Always run the ~2.5m read-only
  4-lens seam audit ([`room-manager` §6 B](../room-manager/SKILL.md#anti-debt-protocol-execution)) on the
  merged tree. Close every `hollow` / `broken` edge before ticking `Exit Gate`.

### 6. Kernel Councils: Adversarial Clean-Twin Counterexample Checklist

Any council whose blueprint touches `src/server/kernel/**` MUST include a
counterexample proof table in its blueprint. Each row is a clean twin that must
stay `confirmed: false`, plus the guard that rejects it:

| Counterexample | Must hold |
| :--- | :--- |
| Self-ID attestation | A foreign or membership-wrapper ID can never stand in for the caller's own attested ID |
| Parent / FK ID aliasing | A parent or foreign-key ID matching the target ID is not an ownership proof |
| Non-REST transport parity | GraphQL / RPC / form transports go through the same premises as REST |
| Intervening grants | A grant issued between the control and variant requests refutes the finding |
| Create-into-restricted-collection | A create that lands in a collection the actor may legitimately write is not a bypass |
| Missing-header CSRF `403` | A `403` caused by a missing CSRF header is neither a bypass nor an authorization-denial premise |

Every R3-05 kernel stream's initial lease also pre-includes
`src/server/verify/leads/reject-lattice.ts`,
`src/server/verify/leads/refuted-reject-codes.ts`,
`scripts/kernel-manifest.json`, and `scripts/kernel-guards-baseline.json`.
This avoids mid-wave lease bounces when new reject codes or guards are added.

---

## Step-by-Step Procedure

### Step 1 — Write One Grounded, Full-Problem Brief + 4 Lens Headers

> **Anti-pattern — NEVER shard seats by subsystem or sub-topic.** All 4 seats
> MUST receive **identical empirical data, codebase anchors, hard invariants,
> and the same 6-section output contract** over the full problem, and answer
> those **exact same 6 sections** independently — never sharded by subsystem —
> differing ONLY in their 2–3 line analytical lens header and the
> [model-family framing register](#3-dual-register-framing-by-model-family-operator-directive)
> (Gemini: security-researcher register; Claude: systems-engineering / QA
> register) so all 4 seats engage at full depth. Never hand one seat "the planner", another "the
> verifier", and another "the storage layer": sharded seats produce siloed
> single-author designs with nothing to triangulate, whereas full-problem
> overlap is what turns cross-family agreement into real consensus.

Create `<artifactDir>/scratch/council-brief-<slug>.md` (keep it **<= 120 lines**) containing:
1. **The Problem & Empirical Baseline:** Exact observed symptoms, metrics, spend/latency/recall numbers, and why incremental tweaks failed. **Recall councils:** paste the [`$0` pre-council death-map](#2-mandatory-60-second-0-pre-council-death-map) table + `Triggers` block verbatim here and name its `RANKED_BOTTLENECK` as the target.
2. **Hard Invariants & Constraints:** Safety/zero-FP rules, review lanes, file-size/complexity budgets, and a **polyglot / anti-overfitting check** (state explicitly if the solution must generalize beyond one language, framework, or benchmark). **Binding (`NO-ARBITRARY-CAPS-PROPOSALS`):** seat briefs and blueprints NEVER propose arbitrary numeric count / TTL / LOC / time caps (e.g. `<= 3` active experiments, `14d` expiry hard-fails); enforce structural invariants + informational telemetry instead. A truly unavoidable hard cap goes in its own `<pino-action>` card with NO `recommended` option (human-only, never auto-picked).
3. **Key Codebase Anchors:** Repo-relative paths + key subsystems/directories to inspect read-only (never dump raw logs or massive files). Seats read the tree at the dispatcher's `HEAD`.
4. **Forced Output Contract (all 4 seats answer the exact same 6 sections over the full problem):**
   - Root structural diagnosis (with exact `file:line` evidence)
   - Core paradigm shift & replacement architecture (with diagram)
   - Top 5–6 boldest concrete moves ranked by impact ÷ effort (**including exact legacy modules/hacks to DELETE**)
   - **Dependency DAG & Aggressive All-At-Once Execution Plan** (Wave 0 = EVERY disjoint stream across the entire design launched simultaneously; Wave 1+ = ONLY hard file-lease or atomic-cutover dependencies, auto-chained as blockers land — NO artificial conservative phasing!; every stream declares `Landing: main | cutover` per [Trunk-First, Thin-Cutover](#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard) — default `main`, `cutover` only for the final default-path swap + legacy deletion)
   - Falsifiable milestone gates & held-out evaluation criteria
   - **Seam-Edge Table + Legacy Dual Paths Deleted in Same Cutover** ([Anti-Debt Protocol](#anti-debt-protocol-canonical-planning-spec); paste its exact table header into the brief)
5. **Filter-Hygiene Rule:** Zero raw exploit/probe strings, zero secrets, zero raw debug dumps in every variant. The shared data blocks (items 1–4) are written in neutral systems-engineering / defensive-QA terms; the narrative wrapper follows the [dual-register rule](#3-dual-register-framing-by-model-family-operator-directive) (Claude seats: systems-engineering / QA register; Gemini seats: security-researcher register) so every seat engages at full depth without spurious safety stops.

Then write one prompt file per seat (all four: `opus`, `fable`, `carbon`,
`neon`), `scratch/council-<slug>-<seat>.prompt.md`
= a 2–3 line **lens header** (the seat's lens from the table, plus "answer
independently over the full problem; you will not see other seats' drafts")
followed by the full-problem brief. Items 1–4 (baseline table, invariants,
anchors, 6-section contract) are byte-identical across all four files; only the
narrative wrapper differs, as one Claude-register variant (shared by `opus` +
`fable`) and one Gemini-register variant (shared by `carbon` + `neon`). Each prompt file must stay <= 48 KB (the dispatcher fails fast
above that — point at files instead of pasting them).

---

### Step 2a — Dispatch the 2 Claude Seats (Opus + Fable) as ONE Read-Only Batch
Write `scratch/council-<slug>.jobs.json` (pure data; relative paths resolve
against the manifest's directory):

```json
[
  { "stream": "c7-opus",  "model": "opus",  "mode": "research", "promptFile": "council-<slug>-opus.prompt.md",  "out": "council-<slug>-opus.md" },
  { "stream": "c7-fable", "model": "fable", "mode": "research", "promptFile": "council-<slug>-fable.prompt.md", "out": "council-<slug>-fable.md" }
]
```

Launch it as **one** background task from the repo checkout
(`WaitMsBeforeAsync: 500`):

```bash
node scripts/kovo-dispatch.mjs --batch "<artifactDir>/scratch/council-<slug>.jobs.json" --pool remote --timeout-sec 3600
```

- **`--pool remote` is the council default** so read-only seats never stall
  behind the `local` `POOL_FLOOR`; drop it only when every remote node is down.
- **Claude seats print, never `Write`.** Each Claude prompt file ends with
  "print your complete 6-section markdown proposal as your final stdout answer".
  `--mode research` sessions are read-only (`Read,Grep,Glob`): telling them to
  call `Write` or save to `scratch/` makes them burn turns or end with a stub.
  `kovo-dispatch --out` captures stdout. Only the Gemini seats write to
  `scratch/` ([Step 2b](#step-2b--always-spawn-the-2-gemini-seats-in-parallel)).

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

### Step 2b — ALWAYS Spawn the 2 Gemini Seats in Parallel
In the same turn as the Step 2a batch launch, spawn both Gemini seats
unconditionally — **regardless of Gemini swarm quota** — so all four seats run
concurrently:
- **Active `/swarm` session:** two read-only spawns,
  `swarm(action="add", workspace="inherit", name="c<N>-carbon",
  model="gemini-4-carbon-high", brief=...)` and
  `swarm(action="add", workspace="inherit", name="c<N>-neon",
  model="gemini-4-neon-xhigh", brief=...)` (if `gemini-4-neon-xhigh` is
  unavailable, retry once with `model="gemini-4-neon-high"`). Each brief
  points at the seat's prompt file and tells it to write its proposal ONLY to
  its unique `scratch/council-<slug>-carbon.md` / `-neon.md` path. Read-only
  `c*-carbon` / `c*-neon` seats are the only Gemini spawns the room HARD BAN
  allows without `exit=42` proof.
- **Normal session (no swarm):** run the same two seats through
  `invoke_subagent(TypeName="research", ...)` or an available Gemini CLI
  model pinned to `gemini-4-carbon-high` / `gemini-4-neon-xhigh`, with the
  same prompt files and `scratch/` output paths.
- **Read-only discipline (non-negotiable):** `workspace="inherit"`, no repo
  edits, no commits, no branches; the only write is the seat's own `scratch/`
  proposal file. A `c*-carbon` / `c*-neon` seat that edits the repo is a
  HARD BAN violation.
- **Spawn failure:** retry the failed seat once (Neon: drop to
  `gemini-4-neon-high`). If it still fails, triangulate with the remaining
  seats and record the missing seat and the error class honestly in the
  provenance header. Quota pressure alone never justifies skipping the spawn.

---

### Step 3 — Collect, Verify & Clean Up
1. Wait reactively for the batch's single wakeup (never poll in a loop), and
   use `swarm_wait` for the `c<N>-carbon` / `c<N>-neon` seats; kill each with
   `swarm(action="kill", name="c<N>-carbon" | "c<N>-neon")` as soon as its
   file lands (never kill a standing `monitor`).
2. Read all 4 proposal files in parallel with `read_file`. Spot-check any
   surprising `file:line` claims if two seats disagree on codebase facts.

---

### Step 4 — Triangulate Into One Flagship Blueprint Artifact
Write `<artifactDir>/<slug>-architecture.md` with `ArtifactMetadata: { UserFacing: true, RequestFeedback: true, Summary: ... }`.

**Do NOT concatenate 4 essays — synthesize aggressively:**
1. **Provenance Header:** Link all 4 raw proposals in `scratch/` and note exact models (Claude seats from the `[kovo-dispatch] DONE` table; Gemini seats from their swarm `model=`, including any Neon XHigh → High fallback; any retry, missing seat, or caveat stated honestly).
2. **Executive Diagnosis:** Distill the convergent root causes with verified `file:line` evidence.
3. **Triangulation Matrix (Table):** Rows = core architectural pillars; columns = the 4 seats and **Triangulated Decision** — calling out unanimous convergence, unique catches from individual seats, same-family cross-model (Opus ↔ Fable, Carbon ↔ Neon) vs. cross-family (Claude ↔ Gemini) agreement, and how tensions/disagreements were resolved.
4. **Empirical / Ground-Truth Cross-Check (High-Leverage Step!):** If real bugs, user traces, production incidents, or benchmark failures exist, map each concrete example against the proposed moves. This step routinely catches critical blind spots that *all four* theoretical proposals missed!
5. **Architecture Diagram (`mermaid`):** One clean `flowchart LR` showing the replacement system end-to-end.
6. **Top 5–6 Ranked Concrete Moves:** Exact modules to create/edit **AND** exact legacy paths/hacks to **delete** (striving for net complexity reduction), plus explicit safety/review gates.
7. **Generalization & Anti-Overfitting Check:** Verify the design doesn't overindex on one language/framework/app, and define a held-out evaluation set.
8. **Aggressive All-At-Once Dependency DAG & Falsifiable Gates (Operator Directive):** Partition strictly by **hard
   file-lease / import / cutover dependencies** — NEVER by conservative calendar phases. Put **every** disjoint stream
   across the whole blueprint into Wave 0 (launched simultaneously in one `--batch`), and auto-chain only hard-dependent
   / atomic-cutover streams into Wave 1+ the instant their blocker merges. Only separate a wave behind an experimental
   gate when a concrete, named falsifying unknown genuinely makes downstream code speculative. Every wave carries hard
   numeric exit criteria, and every stream is a `<= 4–5` file / `<= 12m` slice with a declared file `lease`
   ([§4](#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard)). Apply the [Zero-Bounce
   rule](#4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard) (**Trunk-First, Thin-Cutover**): every stream
   declares `Landing: main | cutover`. Default `main` (~80–90%): prep / refactor slices and wired vertical slices
   (producer + real caller on `main`) auto-merge to `main` once `worker-gate` passes, with `pipelineFlags == []` and
   zero orphan unwired files. `cutover` is reserved for the thin `agents/c<N>-cutover` final swap: flip
   `Execution` / `RunSession`'s default path onto the already-merged components, delete the replaced legacy dual
   paths in the same merge, and certify Layer 1 + Layer 2 `verify-flip-gates.sh` + live warm-farm `0` FP before
   fast-forwarding `main` — never a 15-stream mega-branch, never an unwired producer merged to `main`
   alone. Exit criteria and gates measure outcomes; they never introduce new runtime count / TTL / LOC hard caps
   ([`NO-ARBITRARY-CAPS-PROPOSALS`](#step-1--write-one-grounded-full-problem-brief--4-lens-headers): structural
   invariants + telemetry, or a non-`recommended` `<pino-action>` card).
9. **Seam-Edge Table + Legacy Dual Paths Deleted in Same Cutover:** Merge and de-duplicate the seats' tables into one, resolving every owner conflict to a single stream from item 8. Then run the [completeness check](#anti-debt-protocol-canonical-planning-spec). Any gap means the blueprint is still a draft.

---

### Step 5 — Deliver Concisely to the User
- Link the blueprint artifact (`file://`) and the 4 raw proposals (`scratch/`).
- **Do NOT re-summarize the entire artifact** — highlight only the 2–3 sharpest convergent insights, any ground-truth surprises, and the exact Wave 0 parallel launch + auto-chained cutover plan.
- Present one cohesive `<pino-action>` card whose **Option `a` (`recommended`) is ALWAYS "Execute the entire blueprint all at once"** (launch ALL disjoint streams across the full DAG right now + auto-chain remaining dependent/cutover streams as blockers merge) — NEVER recommend "start Phase 1 only" or hold back disjoint work out of caution.
