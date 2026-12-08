---
name: max-throughput
description: >-
  Use when the operator asks to go faster, parallelize harder, or offload
  compute. Operational playbook for maximum engineering throughput: treat the
  remote lab nodes (`kovo-worker-1` … `kovo-worker-N`) as a general compute
  pool, place every batch job load-aware with `scripts/pool-scheduler.mjs` /
  `run-batch.mjs --pool auto` (live + predicted headroom, admission
  backpressure, no static concurrency caps), route heavy container / VM /
  browser / fuzz / overflow-coding work onto it over secret-free git-bundle
  transport, run a 20× faster zero-blind-debugging
  inner loop (warm target farm → seed-surface ablation → `$0` cassette playback →
  KVM only for certification), run a Continuous AIMD Feeder (hard cap 32,
  target cluster utilization via `pool-scheduler.mjs status`, never stall on
  wave barriers) with the optimistic kernel post-review lane, and run an
  autonomous Opus bug-hunt /
  `kovo.sqlite` forensics factory — without ever relaxing the `0` FP, no-heuristic,
  and structured-evidence guardrails.
---

# Max-Throughput Skill — Compute Pool, Fast Inner Loop, Continuous AIMD Feeder

Load this skill (alongside [`coordinator`](../coordinator/SKILL.md) /
[`room-manager`](../room-manager/SKILL.md)) whenever the operator says *go
faster*, *parallelize*, *use the lab box*, *offload compute*, or a batch is
bottlenecked on local CPU, wall-clock certification, or serialized review.
It never overrides `AGENTS.md`, the R3-05 kernel lane, the Live Public + UI
Dogfood Gate, or the Opus-first 3-tier ladder — it tells you **where** work
runs and **how wide**, not what counts as acceptance.

> Status legend: items marked **(planned)** are approved direction whose
> helper does not exist yet. Dispatch a stream to build the helper before
> relying on it; never hand-roll an ad-hoc SSH/secret path in its place.

## 1. General multi-node remote compute pool (`1 → N` workers)

**The pool.** The registry is `KOVO_COMPUTE_POOL` (JSON or a comma list), else
`~/.config/kovo/compute-pool.json`, else the 4-node default (`local` +
`kovo-worker-1` + `kovo-worker-2` + `kovo-worker-3`, `scripts/lib/pool-profiles.mjs`).
Remote nodes are reached over Tailscale SSH with `BatchMode=yes` (never interactive
prompts). Topology: `local` is the interactive desktop; `kovo-worker-1..3` are
headless workers. `kovo-worker-1` and `kovo-worker-2` are 96-core / `/dev/kvm` /
Docker workers, each hosting 4 warm-farm targets (4+4 split in
`~/.config/kovo/warm-farm-topology.json`: `appToNode` + per-node
`maxStandingContainers`); `kovo-worker-3` hosts no warm-farm apps until the
topology file assigns some. A node advertises the `docker` cap only when `docker`
is on PATH **and** its daemon socket is writable (docker-group access), so a node
without docker-group membership never receives Docker work. Treat
every node as a **general compute pool**, not a single-purpose benchmark box:
anything heavy that is not the coordinator's own reasoning is a candidate.

**Workload routing by profile:**

| Profile | Runs on | Examples |
| --- | --- | --- |
| Heavy containers / VMs / browsers | Remote pool | `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, Docker BuildKit image builds, Layer 2 `docker-compose` + `docker-proxy` smoke, `scripts/release-smoke-vm.sh`, Playwright UI E2E, `kovo-bench` runs, persistent warm OSS + clean-twin target farms |
| Heavy test / fuzz / mutation compute | Remote pool | `scripts/worker-gate.sh` during 6-wide coding bursts, 100k-case kernel property fuzzing, ablation sweeps |
| Overflow coding / Red-Blue / bug-hunt fleet | Wherever the pool scheduler finds headroom; `coding-worker` requires `claude` on the node, so it stays local until a remote node has it | git-bundle sync + `node scripts/run-batch.mjs` on the remote node; branches come back as bundles and still merge only via `merge-queue-daemon.mjs` / `merge-stream.sh` locally |
| Continuous Shadow-CI Sentinel **(planned)** | One remote node, always on | On every push to `main`: the slow checks the 45s fast gate omits (Layer 1 + Layer 2, `$0` cassette playback, held-out suites); **alert only on regressions**, stay silent when green |
| Coordinator reasoning, merges, `main` ref updates | Local only | Never remote — `refs/notes/merge-gate` and the main-ref guard live on the operator host |

Transport today: `foundry/scripts/remote-lab-exec.sh --host <alias>`
(`--check`, `--sync-repo`, `--run-oss`, `--run-bench`; add `--dry-run` to see
the JSON plan). The pool scheduler decides **where**; that wrapper is **how**.
Extend it for new workload kinds instead of writing parallel SSH paths.

### Load-balanced placement: `scripts/pool-scheduler.mjs` (authoritative)

The pool scheduler is the **only** load-balancing mechanism. Do not pick
hosts by hand, and do not set a static `--max-parallel N` to guess capacity.

- **Pre-flight pool check (mandatory before every heavy batch/scan/gate):**
  run `node scripts/pool-scheduler.mjs status` (`--json` for structured output)
  and route to the highest-headroom node (`local`, `kovo-worker-1..3`; using
  `--remote-gate auto` / `--pool auto`) so no box spikes while another sits
  idle. It prints load1/5, cores, free RAM, headroom, heavy-process count,
  capabilities (`claude`, `docker`, `kvm`), and next placement per job kind;
  use `node scripts/pool-scheduler.mjs pick --job <kind>` (exits `3` on `wait`)
  for one-off placements.
- **Batches:** `node scripts/run-batch.mjs` defaults to `--pool auto` when
  `--max-parallel` is omitted. Before each launch it asks the scheduler for
  the node with the highest effective headroom. That headroom is
  `min(free CPU, free RAM)` after subtracting live `load1` and the predicted
  cost of jobs already in flight. Set `--job-kind` (or a per-job `kind` in
  `--jobs-file`) to `coding-worker`, `merge-gate` / `worker-gate`, `tsc`,
  `docker-build`, `bench-scan`, `warm-farm`, `kvm-cert`, or `generic`.
  `--pool local` pins to this host. `--pool remote` uses remote nodes only.
  An explicit `--max-parallel N` alone keeps the legacy static mode; with
  `--pool auto` it acts as a hard ceiling.
- **Reserves:** `local` keeps 40% of cores + 16 GiB for the operator's
  desktop, IDE, browser, and other rooms. Headless nodes keep 15% + 6 GiB
  (up to 85% utilization).
- **Backpressure:** when every eligible node is below 15% headroom or the job
  does not fit, the batch waits (`POOL_WAIT`) and re-probes every
  `--pool-poll-sec`. An idle batch still runs one job (`POOL_FLOOR`), so a
  saturated pool degrades to serial and never thrashes. A job that no node
  can run (missing capability, all nodes offline) exits `69`.
- **Remote placement contract:** only a `--jobs-file` entry with a
  `remoteCmd` can land on a remote node. run-batch runs that command locally
  with `KOVO_POOL_NODE`, `KOVO_POOL_HOST`, `KOVO_POOL_REMOTE`, and
  `KOVO_POOL_JOB_KIND` set, and `remoteCmd` owns the transport (for example
  `remote-lab-exec.sh --host "$KOVO_POOL_HOST" …`). run-batch never builds SSH
  commands or ships credentials itself.
- **Offline nodes** (SSH timeout or error) drop out of placement. They are
  never fatal. Playbook F of the hygiene skill flags them each night.
- **Cluster bar (`scripts/parallel-pulse.sh`, `cluster` in `--json`):**
  `jobsByNode` (live placement leases), `headlessSkew` ((max − min) / max over
  the headless workers), `queueWaitMs` p50/p95, per-node standing/active
  `containersByNode`, and PSI, read from `pool-leases.json` +
  `pool-events.jsonl` (`scripts/lib/pool-events.mjs`; written by every
  pool-leases placement / release and every `probePool`). Container caps and
  app homes come from the canonical `warm-farm-topology.mjs` loader only.
  `ACTION CLUSTER_SKEW` / `CLUSTER_QUEUE_WAIT` /
  `CONTAINERS_OVER_CAP` / `CONTAINERS_UNCAPPED` / `UNLEASED_PLACEMENTS` mean
  placement is drifting; fix the routing, never add a static cap.

**Transport & security invariant (non-negotiable):**

- **Code in:** committed HEAD only, as a `git bundle` streamed over SSH stdin
  (incremental when the node holds an ancestor). Never rely on remote git
  credentials; untracked / ignored / secret files never leave the host.
- **Credentials in:** ephemeral, streamed over SSH stdin into a remote `0600`
  file inside a `0700` `mktemp` dir, removed by a remote `trap … EXIT`. Never in
  argv, env, logs, repos, or a local shell variable. Only profile names are
  printed.
- **Results out:** only commits (as bundles) and structured, secret-free
  JSON / SQLite artifacts (`scorecard.json`, `report.json`, `findings.json`,
  `kovo.sqlite`) into a `0700` dir outside any git working tree.
- Host aliases are strictly validated (`ssh … -- <host>`); remote scripts carry
  no secrets.

## 2. 20× faster inner loop (zero blind VM debugging)

Climb this ladder; never jump to a higher rung to test a fix a lower rung can
prove (AGENTS.md *Fast inner loop* + *Record & replay*):

1. **Persistent warm target farm** — `foundry/scripts/warm-oss-farm.sh`
   **(planned)**: always-on Docker OSS targets + clean twins on the pool's NVMe,
   `<5s` DB reset between attempts, persisted `kovo.sqlite`, durable transcripts,
   and `--record-cassettes` on by default.
2. **Gate A — stage ablation (`<60s`):** `kovo-bench … --seed-surface
   --seed-surface-only` **(planned flags)** isolates the failing stage on a seeded
   surface without discovery cost.
3. **`3s` / `$0` cassette playback:** `--playback-cassettes <dir>` (or
   `KOVO_LLM_CASSETTE_PLAYBACK`) proves deterministic host fixes end to end.
4. **Full warm-farm E2E (`$15–$25` / app):** live agentic run across
   multi-provider Flash failover with the run-wide `stall_timeout` cooldown
   (provider circuit breaker); record cassettes again for the next fix loop.
5. **Clean-room KVM** (`oss-dogfood-vm.sh --local-images --parallel-vms`) —
   **strictly** milestone / release certification, run async on the pool.

## 3. Continuous AIMD Feeder & kernel post-review lane

**Standing policy (locked):** feed work continuously up to the AIMD hard cap
(`32` concurrent streams), targeting cluster utilization reported by
`node scripts/pool-scheduler.mjs status`. Never batch into fixed-width waves
and never stall on a wave barrier: the moment a stream finishes, its lease
frees and the next disjoint item launches. `node scripts/recall-feeder.mjs run
--hard-cap 32` is the feeder (lease-disjoint admission; the AIMD window halves
on provider rate limits and ramps back to the cap). Opus-first; Gemini Neon
High only on `exit 42`, OpenCode last; never sticky. Remote-capable heavy jobs
(`worker-gate`, `tsc`, `docker-build`, `bench-scan`, `warm-farm`, `kvm-cert`)
carry a `remoteCmd` so the scheduler can spill them to the pool.

**The 5 standing velocity primitives:**

1. **Persistent on-disk queue, read on EVERY wakeup and post-compaction
   turn.** `~/.config/kovo/recall-queue.md` (operator queue) plus the feeder
   state (`node scripts/recall-feeder.mjs status`). Context compaction never
   resets the queue, and the queue never waits on chat memory.
2. **`$0` 5-second auto-forensics after every live probe.** Run
   `scripts/wave-forensics-summary.mjs` **(planned)** over the persisted
   `kovo.sqlite` and act on its structured `top_rejected_attempts` tuples.
   Don't dig through raw logs by hand. Until the helper lands, use the §4
   structured `node -e` queries.
3. **Rolling per-app verification on merge.** Replay that app's `$0` 3s
   cassette, then run a 5-min single-app live micro-probe, right after each
   merge. Save full multi-app waves for milestone certs.
4. **Rolling `merge-batch.mjs` sweeps.** Batch 3–5 completed non-kernel
   branches into ONE ~60s gate (`node scripts/merge-batch.mjs <b1> … <b5>
   --remote-gate auto`, `O(log N)` bisect on FAIL) instead of N serialized
   `--auto-merge` gates.
5. **R3-05 #7 optimistic post-merge review for kernel recall fixes**, as
   described below. It still hard-blocks every flip and release while pending.
- **Architectural multi-stream waves** follow the Anti-Debt pattern (§6):
  seam owners in the manifest, `agents/<wave>-int` batch merges, seam audit
  overlapped with certification.
- **Overlap phases:** start Phase N+1 coding while Phase N certifies on the
  pool. Split kernel moves into micro-PRs (`<= 250–300` LOC pure core) separate
  from wiring PRs.
- **Optimistic kernel merges:** `Post-review: pending <review-id>` once green
  `worker-gate` + `0` parity TP/FP regressions + green
  `tests/kernel-adversarial-fuzz.test.ts`; immediately background
  `scripts/kernel-redblue-loop.mjs` to land `Closes-post-review:` +
  `Reviewed-by:` + a rejecting FP pin within 24h.
  `node scripts/check-kernel-review.ts --fail-on-pending` stays fail-closed on
  every default-ON flip and `release-kovo` cut.

## 4. Autonomous Opus bug-hunt & `kovo.sqlite` forensics factory

- **Auto-trigger reflexes ([room-manager §6](../room-manager/SKILL.md#proactive-reflexes-auto-trigger-without-waiting-to-be-asked)):**
  on `0` TP, `< 50%` recall, or a new reject cluster `>= 10`, auto-launch a
  parallel read-only `run_workflow` autopsy within 60s (1 agent per missed
  mutation + 1 per top reject cluster + boundary audit) instead of serial
  `node -e` poking; after 2 consecutive fix waves fail to move headline
  TP/recall, escalate to multi-seat first-principles diagnosis (`run_workflow` /
  `council-plan`) instead of stacking point patches; fan out all conflict-free,
  low-cost, in-headroom tracks immediately, reserve `<pino-action>` cards for
  real tradeoffs, and include an explicit "Do all of the above" option
  (`recommended` when disjoint and within headroom) whenever card options are
  non-exclusive.
- **3-angle research audits in parallel:** one `--mode research` Opus dispatch
  per angle — (a) wiring / flags / dual paths, (b) auth / canary / FactGraph
  plumbing, (c) prompts / reject-hints / runtime↔prompt drift. Each returns a
  structural summary (files, lines, mechanism class, proposed lease split).
- **Forensics miners in parallel:** Opus workers each take a persisted
  `kovo.sqlite` (local or pulled from the pool) and mine `top_rejected_attempts`
  tuples (`{ tool, oracle, method, pathTemplate, opId, failedStage, reasonCode,
  count }`) via structured `node -e` queries — never raw bodies, logs, or probe
  strings.
- **Convert, don't patch:** every mined cluster becomes a class-level host
  capability fix **plus** a clean-twin `0` FP guard and a fast (`<5s`) class
  guard, dispatched as its own disjoint stream.

## 5. Non-negotiable guardrails

- **Zero arbitrary caps — "let the models cook."** The only ceilings are
  operator USD / request / wall-clock budgets plus stall and OOM guards (in
  `src/server/run-safety-budgets.ts`, with truncation telemetry). No hidden
  micro-caps on turns, leads, or attempts. Compute concurrency is paced by
  `scripts/pool-scheduler.mjs` headroom, never by a guessed `--max-parallel`.
- **Zero target-app heuristics.** No per-app paths, names, or tables; only
  general mechanisms.
- **`0` FP and `0` clean-twin FP** on every dev and held-out claim; agentic must
  strictly dominate `--no-llm`.
- **Structured `kovo.sqlite` evidence before every conversion edit.** No fix
  from aggregate counters or memory; start from the exact failing tuple.
- Throughput never buys exemptions: kernel lane, flip gate, file leases, and
  secret hygiene apply unchanged on every node.

## 6. Anti-Debt waves at full speed

`ANTI-DEBT-PROTOCOL: a` runs inside the continuous feeder cadence (§3) and adds no
serial step. The spec lives elsewhere: the Seam-Edge Table and the *Legacy
Dual Paths Deleted* list are in
[`council-plan`](../council-plan/SKILL.md#anti-debt-protocol-canonical-planning-spec),
and the zero-flag lifecycle and 4-lens exit gate are in
[`room-manager` §6](../room-manager/SKILL.md#anti-debt-protocol-execution).
This section covers only how to run them fast.

1. **Owners in the first manifest.** Every Seam-Edge row's *Owning Stream* is a
   `stream` in the wave's single `kovo-dispatch.mjs --batch` manifest. That
   stream's `promptFile` lists its owned Edge IDs, the live-trace counter it
   must assert `> 0`, and the legacy paths it deletes. Manifest keys stay
   `stream` / `promptFile` / `model` / `mode` / `out`. If an edge has no
   stream in the manifest, the wave is not ready to launch.
2. **Batch-merge, never serial.** Land finished streams in one call:
   `node scripts/merge-batch.mjs <b1> <b2> … --base agents/<wave>-int --remote-gate auto`.
   For single-stream work, drop `--base`; it defaults to `main`. Dispatch
   int-branch waves **without** `--auto-merge`, because `--auto-merge` always
   targets `main`.
3. **Certify and audit in parallel.** Once the int tree is green, launch both
   in the same turn:
   - the live-trace loopback plus `scripts/verify-flip-gates.sh` Layer 1/2,
     on `kovo-worker-1` through the pool (§1);
   - the 4-lens seam-audit batch (2 `opus` + 2 `fable`, `--mode research`).

   The ~3m audit finishes inside the certification wall-clock, so it costs
   `0` extra time. Next-wave coding still overlaps both (§3).
4. **Land and delete in one merge.** Merge the int branch onto `main` with
   `merge-batch.mjs`, ON, with the legacy paths deleted. Then tick the plan's
   Exit Gate in `priorities.md`.

## 7. 4-Track Cluster Saturation Practice (`LOCK-SATURATION-PRACTICE-2: a`)

Keep all four lanes full whenever headroom allows; every lane is gated by `$0`
tooling, never by guesswork.

| Lane | Runs | Gate (all `$0`) |
| --- | --- | --- |
| 1. Orthogonal coding | up to **3** disjoint coding councils (strict file leases) | `next-council-gate.mjs`: `codingCouncils < 3` |
| 2. Always-warm deliberation | up to **2** read-only councils (`--pool remote`, stdout-direct) | `deliberatingCouncils < 2`, headless headroom `>= 50%`, weekly Claude quota `< 60%` consumed (`claude_quota_guard`) |
| 3. Idle-Docker shadow verification | `$0` `--no-llm` + 6 clean-twin shadow sweep | `0` active ephemeral containers on the node and `> 10` non-test commits since the last sweep stamp |
| 4. Continuous QA | merge gates, kernel post-review, bug-hunt (§3–§4) | existing feeder / pulse rules |

- **Approval boundary.** Auto-run `$0` / read-only work silently (Lane 2
  deliberation, Lane 3 shadow sweeps, gate re-runs). Keep the 1-tap
  `<pino-action>` before any new coding DAG (Lane 1), kernel diff, release
  cut, or live Flash spend.
- **`ACTION CLUSTER_UNDERUTILIZED`** (`parallel-pulse.sh`: every online
  headless node `>= 60%` free, `< 6` headless jobs, idle Docker stacks or `0`
  jobs) → start the Lane 3 shadow sweep on the idle Docker nodes and run
  `node scripts/next-council-gate.mjs --json` to fill Lane 2. Never start a
  coding DAG from this alert alone.
