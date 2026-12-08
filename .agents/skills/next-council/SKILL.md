---
name: next-council
description: >-
  Use at every Wave-0 completion (>= 70% of an active council's Wave 0 checked in priorities.md),
  after every Exit Gate / 8-app warm-farm certification, on the 4-hourly daemon safety-net cron, or
  when an operator says "run next-council". A `$0` deterministic gate
  (`scripts/next-council-gate.mjs`) decides from objective telemetry whether to stay 100% silent
  (`YIELD`), quietly refresh stale warm-farm data (`REFRESH_DATA_FIRST`), or pitch ONE cohesive card
  with a ranked top-3 slate of data-backed recall architecture councils (`PROPOSE_NEXT_COUNCIL`).
  Never vibe-schedules a council.
---

# Next-Council Skill

Keeps exactly one recall architecture council in the runway so implementation never idles waiting
for the next blueprint — and never pitches one the data does not justify. Every decision is a
threshold on structured signals; the skill spends `$0` LLM until the operator approves a council.

All state lives outside the repo:

| File | Purpose |
| --- | --- |
| `~/.config/kovo/next-council-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) | pitched / launched / completed councils, `snoozedTopics`, last warm-farm sweep stamp |
| `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`) | set by `scripts/merge-stream.sh` while `main` is red |
| `~/.config/kovo/priorities.md` (`KOVO_STATE_DIR`, `--priorities`) | `## Plan C<N>:` council sections (room-manager Proactive Reflex #7 format) |

The ledger is written atomically (temp file + rename). A corrupt ledger exits `2` and is never
overwritten: fix or delete it by hand.

## Step 1 — `$0` gate (`<2s`)

```bash
scripts/parallel-pulse.sh --json > "$TMPDIR/pulse.json"   # optional: feeds ARCH_DEBT_TRIPWIRE
node scripts/next-council-gate.mjs --json --runs-dir <warm-farm-runs-dir> --pulse-json "$TMPDIR/pulse.json"
```

Inputs: `recall-death-map.mjs` (in-process via `--runs-dir`, or a precomputed `--death-map-json`),
`pool-scheduler.mjs status --json` (headroom + weekly Claude quota; live with a short SSH timeout,
or `--pool-json`), the pulse
`repeatPatchEscalations`, `priorities.md`, and the ledger. Unavailable probes are listed in
`probeErrors` — never silently treated as healthy.

## Step 2 — Branch strictly on `action`

| `action` | Fires when (first match wins) | Do |
| --- | --- | --- |
| `YIELD` | `main_red_lock` · `council_pipeline_full` (`codingCouncils >= 3 \|\| deliberatingCouncils >= 2`: coding = unfinished `Plan C<N>` + `launched` ledger entries not in `phase: "deliberating"`; deliberating = `deliberating` entries touched within 48h; `--max-coding-councils` / `--max-deliberating-councils`) · `claude_quota_guard` (weekly Claude quota `>= 60%` consumed per `pool-scheduler.mjs status --json`) · `recall_target_met` (`>= 80%` recall at `0` clean-twin FP on all 8 apps) · `low_cluster_headroom` (max headless headroom `< 25%`) · `no_triggers_fired` | **Stop with zero user output.** No card, no status line, no ledger write. |
| `REFRESH_DATA_FIRST` | no death-map data, sweep `> 24h` old, `> 20` non-test commits since the sweep, or `< 4` of the 8 canonical apps covered (`formbricks twenty documenso directus chatwoot label-studio xwiki grafana`) | Quietly re-sweep every `refreshPlan` app on its home headless node (`kovo-worker-1..2`), then `--mark-sweep` and re-run Step 1. Never ping the user. |
| `PROPOSE_NEXT_COUNCIL` | any non-snoozed trigger: `RUNWAY_PIPELINING` (Wave 0 `>= 70%` with `0` queued blueprints) · `FUNNEL_CLIFF` (reject code `>= 5` across `>= 2` apps, any `ubCeiling > confirmed`, or fleet recall `< 60%`) · `BREADTH_CONVERSION_GAP` (CAM `>= 75%` with `< 25%` conversion, or `>= 2` core classes at `0` live confirmations) · `ARCH_DEBT_TRIPWIRE` (`ESCALATE ARCHITECTURE MOVE`, or `> 3000` net non-test LOC over the last 3 councils without a simplification pass) | Step 3 with the returned `candidates` (top 3, ranked by `impactScore`). |

Stamp a finished sweep (thresholds are overridable via `--max-sweep-age-hours`,
`--max-commits-since-sweep`, `--min-apps`):

```bash
node scripts/next-council-gate.mjs --mark-sweep '{"lastSweepSha":"<sha>","appsCovered":["grafana","xwiki"],"recallPct":62,"cleanTwinFp":0}'
```

## Step 3 — ONE cohesive card

Record the pitch, then emit exactly one card. Each option states the full path (council → blueprint
→ Wave 0 → Exit Gate) and quotes the candidate's `evidence`, `leaseStatus`, and `antiFpNote`.

```bash
node scripts/next-council-gate.mjs --record-proposal '{"id":"C<N>","topic":"<candidate.topic>","status":"proposed","triggerReasons":["FUNNEL_CLIFF"]}'
```

```xml
<pino-action tag="NEXT-COUNCIL-<N>" question="Launch the next recall council?">
  <option key="a" recommended>Launch #1 <title> as a 4-seat council-plan (Opus + Fable + Carbon + Neon, read-only --pool remote, stdout-direct) → blueprint → Wave 0 → Exit Gate C<N></option>
  <option key="b">Launch #1 + #2 in parallel (only when disjoint and headroom allows)</option>
  <option key="c">Snooze <topic> for 24h</option>
</pino-action>
```

Fenced here for illustration; emit real cards unfenced. On approval follow
[`council-plan/SKILL.md`](../council-plan/SKILL.md), then `--record-proposal` with
`"status":"launched"` (and `"planId":"C<N>"`; a read-only council still deliberating is
`"status":"deliberating"` and holds a deliberation slot, not a coding slot); on `completed`, include `netLocDelta` and
`simplificationPass` so `ARCH_DEBT_TRIPWIRE` can measure LOC creep. On snooze:

```bash
node scripts/next-council-gate.mjs --snooze <topic> --hours 24
```

A snoozed topic is excluded from the slate (and cannot fire its trigger alone) until it expires.

## Step 4 — Cadence

1. **Event hooks (primary):** room-manager §6 runs Step 1 whenever an active council crosses
   `>= 70%` of Wave 0 and whenever an `Exit Gate` / 8-app warm-farm certification finishes.
2. **Daemon safety net:** cron `0 */4 * * *` with `IsDaemon: true` — 100% silent on `YIELD`.
3. **On demand:** "run next-council".

## Anti-spam & lease hygiene

- At most one open `NEXT-COUNCIL-*` card; a new one `supersedes` the old tag.
- Never re-pitch a snoozed topic before `snoozeUntilIso`; never pitch on `YIELD` or
  `REFRESH_DATA_FIRST`.
- Council deliberation is read-only (`--pool remote`, stdout-direct), so it always overlaps Wave-1
  coding safely. `leaseStatus` governs the *implementation* that follows: `SAFE_TO_CODE_NOW` (no
  active coding council), `SAFE_TO_PLAN_NOW` (plan now, queue coding behind active leases),
  `WAIT_FOR_CUTOVER` (topic or refactor collides with an in-flight council — plan only, code after
  its cutover).
- Refresh sweeps run only on idle headless nodes and never touch an active implementation lease.
