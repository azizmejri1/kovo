---
name: trajectory-audit
description: >-
  Break local-optimum incrementalism when shipping councils stops moving the north-star metric
  (live warm-farm `confirmed` findings on held-out OSS at strict 0.0% clean-twin FP). Triggered
  automatically when `scripts/next-council-gate.mjs --json` returns
  `action: "RECOMMEND_TRAJECTORY_AUDIT"` (completed councils plateau on `recallPct`, or net
  non-test LOC / `ARCH_DEBT_TRIPWIRE` rises while live recall stays flat or core non-AuthZ classes
  stay at 0), and on demand when an operator says "run trajectory-audit". Runs a `$0` outside-view
  snapshot, a read-only 3-family clean-slate consultation (Opus + Carbon + Neon), and ends in ONE
  human-gated `<pino-action>` card: launch a challenger experiment vs. stay the course.
---

# Trajectory Audit Skill

The next-council runway is excellent at finding the *next* seam to patch. It is structurally blind
to whether patching seams is still the right game. This skill steps outside the pipeline: it asks
whether we are hill-climbing a local optimum and, if so, which clean-slate challenger built on the
untouched Confirmation Kernel could leapfrog it. It never proposes another incremental seam patch.

**North-star:** live warm-farm `confirmed` findings on held-out OSS at strict `0.0%` clean-twin FP,
reported for both `--no-llm` (deterministic floor) and `agentic` (increment over the floor).

## When it runs

| Trigger | Source |
| --- | --- |
| `RECOMMEND_TRAJECTORY_AUDIT` · `recall_plateau_across_councils` | the last `--plateau-councils` (default `2`) completed councils recorded pairwise non-increasing `recallPct` |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_flat_recall` | rising net non-test LOC (`netLocDelta > 0`) or `ARCH_DEBT_TRIPWIRE`, while live fleet `recallPct` `<=` the window's baseline council snapshot |
| `RECOMMEND_TRAJECTORY_AUDIT` · `complexity_divergence_zero_non_authz` | rising LOC / arch debt while every core non-AuthZ class stays at `0` live confirmations in every windowed snapshot and the latest sweep |
| On demand | operator says "run trajectory-audit" |

The gate only reaches this branch after every `YIELD` guard (`main_red_lock`,
`council_pipeline_full`, `claude_quota_guard`, `recall_target_met`, `low_cluster_headroom`) and
after `REFRESH_DATA_FIRST`, so it never fires on stale data or a red `main`. It is suppressed while
`trajectory-audit` is snoozed or an audit is still open in the ledger. A **completed** audit resets
the plateau window: only councils completed after it count toward the next trigger.

The gate reads completed-council snapshots from the next-council ledger. Record them when a
council's Exit Gate lands (see [`next-council` Step 3](../next-council/SKILL.md#step-3--one-cohesive-card)):

```bash
node scripts/next-council-gate.mjs --record-proposal '{"id":"C<N>","topic":"<topic>","status":"completed","recallPct":<fleet recall at the exit sweep>,"netLocDelta":<net non-test LOC>,"confirmedByVulnClass":{"authz":<n>,"ssrf":<n>}}'
```

When `action === "RECOMMEND_TRAJECTORY_AUDIT"`, the returned top-3 `candidates` are **context
only**. Do not queue another incremental seam council from them until the audit card is answered.

## Step 1 — `$0` outside-view reality snapshot

Macro metrics only. Deliberately exclude granular seam reject counters, per-op funnels, and
`top_rejected_attempts` tuples: they pull every seat back into the local optimum.
Write `<artifactDir>/scratch/trajectory-audit-<slug>.snapshot.md` (neutral defensive-QA terms,
zero secrets, zero raw probe strings, zero raw logs). It contains:

1. **North-star trend.** Live warm-farm recall and `confirmed` count across the recent completed
   councils (the gate's `trajectoryAudit.evidence.window` plus the ledger's completed entries), split by
   class family (AuthZ vs. non-AuthZ) and by mode (`--no-llm` vs. `agentic`), with clean-twin FP for each
   sweep. Pull the numbers from `node scripts/next-council-gate.mjs --json` and the ledger's
   `recallPct` / `confirmedByVulnClass`; never re-derive them from raw run logs.
2. **Cost and wall-clock trend.** `$/finding` and wall-clock per sweep across the same window (the
   `scripts/arena-race.ts` scorecard columns `$/FINDING` and `WALL_S` when available).
3. **Codebase LOC split** (non-test TypeScript, from `HEAD`):
   ```bash
   loc() { git ls-files -- "$@" | grep -E '\.ts$' | grep -vE '(^|/)tests?/|\.test\.ts$' | xargs -r cat | wc -l; }
   echo "kernel $(loc src/server/kernel)"
   echo "middle $(loc src/server/verify src/server/discovery src/server/engine src/server/orchestration)"
   echo "boundary $(loc src/server/boundary)"
   ```
   Report the split next to each recent council's `netLocDelta`.
4. **Recently merged councils and milestones.** Plan IDs, titles, and exit-gate outcomes from
   `~/.config/kovo/priorities.md` (`## Plan C<N>` sections) and the ledger's `completed` entries.

## Step 2 — 3-family clean-slate consultation (read-only)

Three seats from three families answer over the **byte-identical** Step 1 snapshot:

| Seat | Model | Dispatch |
| --- | --- | --- |
| `ta<N>-opus` | `claude-opus-5-5` | `scripts/kovo-dispatch.mjs --batch … --mode research --pool remote` (read-only, stdout-direct; follow [`council-plan` Step 2a](../council-plan/SKILL.md#step-2a--dispatch-the-2-claude-seats-opus--fable-as-one-read-only-batch)) |
| `ta<N>-carbon` | `gemini-4-carbon-high` | read-only `swarm(action="add", workspace="inherit", …)`, writes only `scratch/trajectory-audit-<slug>-carbon.md` ([`council-plan` Step 2b](../council-plan/SKILL.md#step-2b--always-spawn-the-2-gemini-seats-in-parallel)) |
| `ta<N>-neon` | `gemini-4-neon-xhigh` (fallback `gemini-4-neon-high`) | same as Carbon, writes only `scratch/trajectory-audit-<slug>-neon.md` |

**Framing.** The snapshot block is identical for all seats. Only the short narrative wrapper follows
the [`council-plan` §3 dual-register rule](../council-plan/SKILL.md#3-dual-register-framing-by-model-family-operator-directive).
The Claude seat gets systems-engineering / multi-tenant contract-verification terms, and its
brief must pass `scripts/check-worker-brief.mjs` ([`SAFE-PROMPT-ENCODING: a`](../room-manager/SKILL.md#safe-prompt-encoding-safe-prompt-encoding-a)).
The Gemini seats get the security-researcher register. Filter hygiene applies to every variant.

**Hard rule in every brief:** *Do NOT propose another incremental seam patch, prompt tweak,
threshold change, or reject-code fix on the current pipeline. Proposals that do are discarded.*

Every seat answers exactly these 4 questions:

1. **Local optimum?** Are we hill-climbing a local optimum? What structural evidence in the snapshot
   proves or refutes it (recall slope vs. LOC slope, AuthZ vs. non-AuthZ divergence, `--no-llm` vs.
   `agentic` gap, `$/finding` trend)?
2. **Clean-slate challenger.** Keeping ONLY the untouched R3-05 Confirmation Kernel
   (`src/server/kernel/`), `KovoScanRuntime` (`src/server/app/kovo-scan-runtime-adapter.ts`), and
   today's base models, what 10× simpler challenger architecture could leapfrog recall and cost?
3. **Cheapest falsifying experiment.** What is the smallest quarantined experiment under
   `src/server/experiments/<name>/` (registered in `src/server/experiments/registry.ts`, running on
   `KovoScanRuntime`), gated by the `scripts/experiment-smoke.ts` First-Contact Liveness smoke and raced
   head-to-head against `default` via `scripts/arena-race.ts` (strict clean-twin veto), that would
   falsify the challenger? State the pass/fail criterion on the north-star metric.
4. **Deletion plan.** If the challenger wins, which legacy middle-layer subsystems
   (`verify/`, `discovery/`, `engine/`, `orchestration/`) get deleted, and in what order?

Collect the Claude seat from the batch table and the Gemini seats via `swarm_wait`. Kill each Gemini
seat once its file lands. If a seat fails after one retry, triangulate with the rest and record the
gap in the provenance header.

## Step 3 — Triangulate and present ONE human-gated card

Write `<artifactDir>/trajectory-audit-<slug>.md`:

- **Provenance header:** seat models (from the dispatch table / swarm), snapshot path, gate
  `trajectoryAudit.reasons` + `evidence`.
- **Triangulation matrix:** one row per question (Q1–Q4), one column per seat, plus an
  **Agreement** column (`3/3`, `2/3`, `split`) and the strongest structural evidence cited.
- **Challenger shortlist:** each challenger with its experiment dir name, smoke + arena gate, and
  falsification criterion (north-star at `0` clean-twin FP, `--no-llm` and `agentic`).
- **Deletion map:** legacy subsystems retired if the challenger wins.

Record the audit as open, so the gate stays quiet while the operator decides:

```bash
node scripts/next-council-gate.mjs --record-proposal '{"id":"TA<N>","topic":"trajectory-audit","status":"deliberating","triggerReasons":["recall_plateau_across_councils"]}'
```

Then emit exactly one card. Pausing or pivoting a major roadmap track is a human decision, so the
card carries **no `recommended` option**:

```xml
<pino-action tag="TRAJECTORY-AUDIT-<N>" question="Recall has plateaued across recent councils. Pivot to a clean-slate challenger?">
  <option key="a">Launch challenger #1 as a quarantined experiment in src/server/experiments/<name>/ → experiment-smoke liveness gate → arena-race vs default on dev + held-out twins (0 FP veto) → hold incremental seam councils until the race lands</option>
  <option key="b">Launch challengers #1 and #2 in parallel (disjoint experiment dirs) → smoke → one arena race → hold incremental seam councils until it lands</option>
  <option key="c">Stay the course: resume the next-council slate (candidates #1–#3) and snooze trajectory-audit for 24h</option>
</pino-action>
```

Fenced here for illustration; emit real cards unfenced, and `supersedes` any open
`TRAJECTORY-AUDIT-*` card.

**On the answer:**

- **a / b:** dispatch the experiment stream(s) per room-manager §6, write a `## Plan C<N>` section
  whose Exit Gate is the arena-race verdict, and keep incremental `NEXT-COUNCIL-*` cards on hold
  until it is checked. Then mark the audit done:
  `--record-proposal '{"id":"TA<N>","topic":"trajectory-audit","status":"completed"}'`.
- **c:** `node scripts/next-council-gate.mjs --snooze trajectory-audit --hours 24`, then mark the
  audit `completed` (resetting the plateau window) and resume the
  [`next-council`](../next-council/SKILL.md) flow.

## Anti-spam

- At most one open `TRAJECTORY-AUDIT-*` card. An open (`proposed` / `deliberating` / `launched`)
  `trajectory-audit` ledger entry suppresses the gate signal (`suppressedBy: "audit_in_progress"`).
- `YIELD` always wins: never run this skill on `main_red_lock`, a full council pipeline, the quota
  guard, or `REFRESH_DATA_FIRST`.
- The whole audit is read-only until the operator picks an option: no branches, no commits, no
  experiment scaffolding before the card is answered.
