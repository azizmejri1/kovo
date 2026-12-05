---
name: bug-hunt-factory
description: >-
  Use when running the recurring (every ~2 hours) diff-gated defensive QA bug-hunt over `main`, or
  when an operator asks for a full milestone bug sweep. A `$0` diff-gate
  (`scripts/bug-hunt-gate.mjs`) decides between yielding to a red main, a `$0` Synth-LLM soak only,
  or a full multi-lens Opus/Fable audit of `lastAuditedSha..HEAD`; findings are deduplicated against
  a persistent fingerprint ledger, indisputable P0/P1 bugs get disjoint auto-fix dispatches that
  respect active file leases and the R3-05 kernel review lane, and the factory stays silent on green.
---

# Bug-Hunt Factory Skill

A recurring, cost-bounded audit loop for `kovo-sh/kovo`. It finds real regressions introduced
since the last audit, records them once, and dispatches fixes without colliding with live streams.
It never spends LLM budget when nothing meaningful changed, and never pings the user when green.

All state lives outside the repo:

| File | Purpose |
| --- | --- |
| `~/.config/kovo/bug-hunt-ledger.json` (`KOVO_STATE_DIR`, `--ledger`) | `lastAuditedSha`, `rotationCursor`, last 50 `runs`, `findings` keyed by fingerprint |
| `~/.config/kovo/main-red.lock` (`KOVO_GATE_STATE_DIR`, `--red-lock`) | set by `scripts/merge-stream.sh` when `main` is red |

The ledger is written atomically (temp file + rename). A corrupt ledger fails the gate with exit
`2` and is never overwritten: fix or delete it by hand.

## Step 1 — `$0` diff-gate

```bash
node scripts/bug-hunt-gate.mjs --json
```

Branch strictly on `action`:

| `action` | Meaning | Do |
| --- | --- | --- |
| `YIELD_RED_MAIN` | `main-red.lock` exists | Stop **silently**. Red-main repair owns the tree; no audit, no soak, no ledger write. |
| `SOAK_ONLY` | `< 3` non-test commits **and** `< 250` non-test changed LOC since `lastAuditedSha` | Run Lens D only (Step 2). Green -> stay silent and do NOT `--mark-audited` (the small delta accumulates into the next full run). Red -> treat each soak violation as a candidate finding (Step 4). |
| `RUN_FULL` | initial run, unreachable `lastAuditedSha`, `>= 3` non-test commits, or `>= 250` non-test LOC | Run Steps 2, 4, 5. |

"Non-test" means paths under `src/`, `scripts/`, `packages/`, `worker/`, excluding any `tests/`
directory and every `*.test.*` file. Merge commits are not counted; docs never count.

Useful output fields (`RUN_FULL`):

- `headSha`, `range` (`<lastAuditedSha>..HEAD`, `null` on an initial run), `nonTestCommits`,
  `nonTestChangedLoc`, `thresholds`.
- `lenses`: the next 2 rotating split-brain lenses, already paired `[opus, fable]`.
- `activeLeaseFiles` (+ `activeLeaseFilesTruncated`, `worktrees`): dirty files in every non-main
  worktree. Never dispatch a fix that touches one of these.
- `knownOpenFingerprints` (`open` | `in_flight`) and `knownFixedFingerprints` (`fixed` |
  `wont_fix`): paste both into every lens prompt as "already tracked, do not re-report".

Thresholds are tunable per invocation (`--min-commits <n>`, `--min-loc <n>`); keep the defaults
for the recurring cadence.

## Step 2 — 4-lens cadence dispatch (`RUN_FULL`)

The six split-brain lenses rotate two at a time (`rotationCursor % 6`), so all six are covered
every three full runs:

`storage-ui-mcp` -> `kernel-replay-narrative` -> `c16-protocol-floor` -> `real-cve-circularity` ->
`lifecycle-concurrency` -> `accel-vel-infra` -> (wrap)

| Lens | Seat | Scope |
| --- | --- | --- |
| A | `opus`, `--mode research` | Exact delta audit of `range` (`git diff <range> -- src scripts packages worker`) |
| B | `opus`, `--mode research` | `lenses[0].lens` split-brain lens over the whole subsystem, delta-weighted |
| C | `fable`, `--mode research` | `lenses[1].lens` split-brain lens over the whole subsystem, delta-weighted |
| D | `$0` CLI | 50-seed Synth-LLM soak |

Dispatch A, B, and C together in ONE batch on the shared pool (Claude seats only; zero Gemini
quota burn on the recurring cadence):

```bash
node scripts/kovo-dispatch.mjs --batch "$SCRATCH/bug-hunt-batch.json" --pool auto
```

```json
[
  { "stream": "bh-delta-<short-sha>", "promptFile": "lens-a.md", "model": "opus", "mode": "research", "out": "lens-a.out.md" },
  { "stream": "bh-<lens0>-<short-sha>", "promptFile": "lens-b.md", "model": "opus", "mode": "research", "out": "lens-b.out.md" },
  { "stream": "bh-<lens1>-<short-sha>", "promptFile": "lens-c.md", "model": "fable", "mode": "research", "out": "lens-c.out.md" }
]
```

Every lens prompt must:

- frame the work as defensive QA review of Kovo's own code (no target apps, no live scans);
- name the exact `range` / lens scope and list `knownOpenFingerprints` + `knownFixedFingerprints`;
- follow the AGENTS.md slice-only rules (grep first, read 50–150 line ranges; never raw debug
  dumps, benchmark logs, or concrete probe strings — refer to probe classes only);
- return a structured list only: `{ severity: P0|P1|P2, file, line, symbol, class, summary,
  failureScenario, confidence }`, where `class` is a short kebab-case failure class
  (`lost-update`, `lease-leak`, `silent-catch`, `unbounded-cap`, ...).

Run Lens D on the coordinator host while the batch is in flight (no LLM, `$0`):

```bash
node scripts/synth-llm.ts soak --seeds 25 --policy chaos-fuzzer --out "$SCRATCH/soak-chaos.json"
node scripts/synth-llm.ts soak --seeds 25 --policy adversarial-liar --out "$SCRATCH/soak-liar.json"
```

Inspect soak results with a short `node -e` over `ok`, `invariantViolations`, and
`top_rejected_attempts` only — never raw bodies or logs.

## Step 3 — on-demand full 8-lens milestone sweep

Only when the operator explicitly asks, or right after a major council landing (not on the
recurring cadence):

- Lens A (delta since `lastAuditedSha`, or since the milestone base the operator names);
- all six split-brain lenses at once (alternate `opus` / `fable` seats);
- two cross-family seats: Gemini 4 Carbon High and Gemini 4 Neon XHigh (same structured prompt);
- a 100-seed soak (`--seeds 50` per policy).

Afterwards mark audited with `--advance-rotation 0`: the sweep covered every lens, so the
recurring rotation simply continues where it was.

## Step 4 — triangulate, dedup, auto-fix guardrails

1. **Dedup.** Compute each candidate's fingerprint (`file:symbol:class`, or a stable `id`) and drop
   anything in `knownOpenFingerprints` / `knownFixedFingerprints`. Merge duplicates across lenses;
   agreement across seats or families raises confidence.
2. **Verify before recording.** A finding is "confirmed" only if the coordinator (or a short
   read-only verify worker) traces the exact code path and the failure scenario holds. Drop P2s
   and anything speculative; they do not enter the ledger.
3. **Record** each confirmed P0/P1:

   ```bash
   node scripts/bug-hunt-gate.mjs --record-finding \
     '{"file":"src/server/x.ts","symbol":"fn","class":"lost-update","severity":"P1","line":42,"summary":"..."}'
   ```

   Upserts keep prior fields; update `status` (`open` -> `in_flight` -> `fixed` | `wont_fix`) and
   `fixBranch` as the fix moves.
4. **Auto-dispatch fixes** only for indisputable P0/P1 bugs whose files do NOT intersect
   `activeLeaseFiles` (re-run the gate right before dispatch if the audit took long). One branch
   per fix, disjoint file leases, `--record-finding` with `"status":"in_flight","fixBranch":...`.
   Every fix brief demands a fast (<5s) class-level regression guard (AGENTS.md "Systemic fixes").
   - **Non-kernel fixes:**
     `node scripts/kovo-dispatch.mjs --stream bh-fix-<slug> --prompt-file <brief> --model opus --auto-merge --auto-repair 2`
   - **Confirmation-kernel fixes** (`src/server/kernel/**` or anything matched by
     `scripts/kernel-manifest.json`): NEVER `--auto-merge`. Dispatch without it, then require the
     R3-05 independent fresh-Opus review (`Reviewed-by: claude-opus-5-5 <bypass-case-id>` + a
     rejecting FP bypass corpus pin) and `node scripts/check-kernel-review.ts --fail-on-pending`
     clean (0 open post-reviews) before `bash scripts/merge-stream.sh agents/bh-fix-<slug>`.
   - Overlapping a lease, ambiguous, or design-level? Record it `open` and surface it in Step 5
     instead of dispatching.
5. **Close the audit** once all lenses returned (even with zero findings):

   ```bash
   node scripts/bug-hunt-gate.mjs --mark-audited <headSha> --advance-rotation 2 \
     --summary '{"lenses":["delta","<lens0>","<lens1>"],"newP0":0,"newP1":0,"soakOk":true}'
   ```

   Use the `headSha` the gate reported, not a newer `HEAD`, so commits that landed mid-audit are
   picked up by the next run. If a lens worker failed, do not mark audited; rerun next tick.

## Step 5 — quiet-on-green reporting

- 0 new confirmed P0/P1 and soak green -> say nothing to the user.
- Otherwise post ONE concise update: per new bug its fingerprint, severity, one-line summary, and
  status (`dispatched -> agents/<branch>`, `landed <sha>`, `awaiting R3-05 review`, or `needs
  operator: overlaps active lease`). No raw diffs, probe strings, or worker transcripts.
- A red soak with no attributable code bug is reported once with the invariant ids only.
