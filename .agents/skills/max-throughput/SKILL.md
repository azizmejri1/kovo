---
name: max-throughput
description: >-
  Use when the operator asks to go faster, parallelize harder, or offload
  compute. Operational playbook for maximum engineering throughput: treat the
  remote lab nodes (`kovo-worker-1` … `kovo-worker-N`) as a general compute
  pool, route heavy container / VM / browser / fuzz / overflow-coding work onto
  it over secret-free git-bundle transport, run a 20× faster zero-blind-debugging
  inner loop (warm target farm → seed-surface ablation → `$0` cassette playback →
  KVM only for certification), launch zero-stall 4–6 wide Opus waves with the
  optimistic kernel post-review lane, and run an autonomous Opus bug-hunt /
  `kovo.sqlite` forensics factory — without ever relaxing the `0` FP, no-heuristic,
  and structured-evidence guardrails.
---

# Max-Throughput Skill — Compute Pool, Fast Inner Loop, Zero-Stall Waves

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

**The pool.** Remote lab nodes registered in `~/.config/kovo/compute-hosts.json`
**(planned registry; until it lands, pass `--host <alias>`)** are reached over
Tailscale SSH with `BatchMode=yes` (never interactive prompts). Reference node:
`kovo-worker-1` — 32 CPUs / 91 GB RAM / 1.8 TB NVMe / `/dev/kvm` / Docker. Treat
every node as a **general compute pool**, not a single-purpose benchmark box:
anything heavy that is not the coordinator's own reasoning is a candidate.

**Workload routing by profile:**

| Profile | Runs on | Examples |
| --- | --- | --- |
| Heavy containers / VMs / browsers | Remote pool | `foundry/scripts/oss-dogfood-vm.sh --local-images --parallel-vms`, Docker BuildKit image builds, Layer 2 `docker-compose` + `docker-proxy` smoke, `scripts/release-smoke-vm.sh`, Playwright UI E2E, `kovo-bench` runs, persistent warm OSS + clean-twin target farms |
| Heavy test / fuzz / mutation compute | Remote pool | `scripts/worker-gate.sh` during 6-wide coding bursts, 100k-case kernel property fuzzing, ablation sweeps |
| Overflow coding / Red-Blue / bug-hunt fleet (`6 → 12` workers) | Local first 6, spill the rest to remote nodes | git-bundle sync + `node scripts/run-batch.mjs` on the remote node; branches come back as bundles and still merge only via `merge-queue-daemon.mjs` / `merge-stream.sh` locally |
| Continuous Shadow-CI Sentinel **(planned)** | One remote node, always on | On every push to `main`: the slow checks the 45s fast gate omits (Layer 1 + Layer 2, `$0` cassette playback, held-out suites); **alert only on regressions**, stay silent when green |
| Coordinator reasoning, merges, `main` ref updates | Local only | Never remote — `refs/notes/merge-gate` and the main-ref guard live on the operator host |

Entry point today: `foundry/scripts/remote-lab-exec.sh --host <alias>`
(`--check`, `--sync-repo`, `--run-oss`, `--run-bench`; add `--dry-run` to see
the JSON plan). Extend that wrapper (or its successor pool scheduler) for new
workload kinds instead of writing parallel SSH paths.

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

## 3. Zero-stall parallel waves & kernel post-review lane

- **One call, 4–6 disjoint Opus streams:** launch every independent lease in a
  single `node scripts/run-batch.mjs` call (Opus-first; Gemini Neon High only on
  `exit 42`, OpenCode last; never sticky). With the pool, widen to `6 → 12` by
  spilling the overflow remotely (§1).
- **Batch merge train:** `node scripts/merge-queue-daemon.mjs --once --push
  --cleanup-worktrees --branches <b1>,<b2>,…` — never serial turn-by-turn merges.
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
  micro-caps on turns, leads, or attempts.
- **Zero target-app heuristics.** No per-app paths, names, or tables; only
  general mechanisms.
- **`0` FP and `0` clean-twin FP** on every dev and held-out claim; agentic must
  strictly dominate `--no-llm`.
- **Structured `kovo.sqlite` evidence before every conversion edit.** No fix
  from aggregate counters or memory; start from the exact failing tuple.
- Throughput never buys exemptions: kernel lane, flip gate, file leases, and
  secret hygiene apply unchanged on every node.
