---
name: hygiene-and-retro
description: >-
  Daily 06:00 local (off-peak) Hygiene, Vestigial Code Sweep & Productivity
  Retro playbook for the room host / coordinator, also invocable on demand
  ("run hygiene retro", "vestigial sweep", "velocity retro"). Every night it
  runs the fast `$0`-LLM check of ALL Playbooks A–H unconditionally, stays
  silent only when all eight are green, and on any red or drift surfaces one
  morning card plus Opus fix workers. Playbook A is a
  telemetry-grounded velocity retro: a ~1s `$0`-LLM structured `node -e`
  metrics check over the worker registry, merge-log summary lines, and the
  room transcript. It stays silent on green days and dispatches 3 read-only
  lenses plus one morning `<pino-action>` card on anomaly. Playbook B is a
  weekly or post-milestone 6-slice vestigial code and dead-path sweep with
  grep-caller proof that feeds `~/.config/kovo/vestigial-ledger.md` and bounded
  Tier-A deletion batches. Playbooks C–H cover test-suite health, downward
  baseline ratchets, prompt/runtime/skill drift, GC on every pool node,
  warm-farm / `$0`-cassette freshness, and AGENTS.md / skill meta-hygiene
  (byte budget, dedup, stale citations). Deep sweeps fan out broadly
  (6–12 read-only Opus lenses in one `run-batch.mjs` batch paced by
  `--pool auto`). Heavy fixes and deep sweeps yield to an active P0
  recall/release wave; the nightly `$0` checks never do.
---

# Hygiene, Vestigial Code Sweep & Productivity Retro

The room host or coordinator runs this skill. It runs every day at **06:00
local**, when no humans are steering and the merge queue is quiet. It is also
the playbook for an on-demand "retro" or "sweep" request. Every heavy step is
delegated, read-only by default, and leaves no trace in chat on green days.

> Loaded alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) and
> [`room-manager/SKILL.md`](../room-manager/SKILL.md). This skill shares their
> 3-tier ladder and never overrides it: Opus via `scripts/dispatch-worker.mjs
> --tier standard`, Gemini Neon only on `exit 42`, and OpenCode last.

## Scheduling

- **Daily trigger:** use a room-host timer at `0 6 * * *` local, for example
  `CronCreate` or the user's systemd timer. The prompt is "run hygiene-and-retro".
- **Cadence:** every playbook has a nightly `$0` check (next section). The
  Monday column lists the deep LLM passes, which also run on any night that
  playbook's `$0` check is red.

  | Playbook | Daily 06:00 (`$0` check, always) | Monday 06:00 / post-milestone / on red |
  | :--- | :--- | :--- |
  | A — velocity retro | A1 metrics check | lenses on anomaly; Monday deep lens pass |
  | B — vestigial sweep | B0 unwired / keep-unwired / ledger-age check | 6+ slices |
  | C — test suite health | C1 slow list, C2 census, C3 new flakes, C4 quarantine expiry | C1/C2/C4 lens pass |
  | D — downward ratchet | D0 baseline checks + slack | ratchet branch |
  | E — prompt ↔ runtime ↔ skill drift | E0 `sys-contract-canary` | full lens pass; also after any tool-schema / prompt merge |
  | F — worktree / Docker / log GC | F GC (every pool node) + disk / pool reachability | yes |
  | G — warm-farm & cassette freshness | G1–G3 | yes |
  | H — `AGENTS.md` & skills meta-hygiene | H1 byte budget + H3 stale citations | H2 lenses + H4 diet branch |

  A milestone merge is a release cut or a P0 acceptance gate flipping green.
- **On demand:** run the same steps. Step 0 still applies.

## Nightly `$0` sweep — ALL Playbooks A–H (every night, unconditional)

Every 06:00 run executes the fast `$0`-LLM check of **all eight playbooks**,
whatever the weekday and whatever Step 0 reports. The checks are read-only,
make no model calls, and take seconds (F also deletes GC targets only after its
dry-run). Step 0 "busy" defers only the **fixes** and the deep fan-out, never
the checks. Each check prints one structured JSON line and is classified
`green` or `red`. **Drift** (a baseline with slack, stale citations, a stale
image) counts as red.

| Playbook | `$0` check (structured output only) | Green when |
| :--- | :--- | :--- |
| A | A1 metrics check | `status: "GREEN"` |
| B | B0: `node scripts/check-unwired.ts --json` (`ok`, `newUnwiredExports`, `invalidKeepUnwired`, `staleKeepUnwired`, `staleDocCitations`) + count `open` rows older than 14 days in `~/.config/kovo/vestigial-ledger.md` | `ok`, the four arrays empty, `0` stale open rows |
| C | C1 one-liner (`>10s` files), C2 `node scripts/lib/fast-test-batches.mjs --json`, C3 one-liner, C4 `bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json` | no new `>10s` file vs last night, `isolated` not up, `0` unrouted new flakes, C4 exit `0` |
| D | D0: `node scripts/check-unwired.ts --json` (`resolvedBaselineExports`), `node scripts/check-function-growth.ts --baseline --json` (`baselineEval.unprunedShrinkCount`), `node scripts/check-empty-catch.ts --json` (`retiredByFile`) | all `ok` **and** no slack (all three empty / `0`) |
| E | E0: `node --test tests/sys-contract-canary.test.ts` (~5s) | pass |
| F | F1–F5 dry-run counts + deletes, `df` free on `/` (every pool node), `node scripts/pool-scheduler.mjs status --json` | nothing refused, `>= 15%` disk free per node, every pool node `online` |
| G | G1 farm status, G2 image freshness, G3 cassette playback | farm `3/3`, image fresh, cassettes pass |
| H | H1 byte budget + H3 stale citations | not `warn`/`over`, `stale: 0` |

- **ALL of A–H green → silent.** Write the 6 log lines (A3) and post nothing.
- **Any red → one morning card + Opus fixes.** Fold every red playbook into
  the single A4 card (one row per red playbook: metric, proposed fix branch).
  For each red with a concrete mechanism, dispatch an Opus implement worker on
  its playbook's fix path (A4 step 2 flakes, B Tier-A batch proposal, C
  `agents/test-batch-*`, D `agents/ratchet-<date>`, E drift batch, F refused
  step on the card only, G G1–G2 retries then card, H `agents/meta-hygiene-<date>`).
  The deep lenses of every red playbook join the one 06:00 fan-out batch.
- **Busy (Step 0):** still run all eight checks and log them. Put the reds on
  the card marked `queued behind P0`, and dispatch fixes only once the P0
  queue is empty. Kernel / telemetry rows stay report-only (Step 0).

## Broad fan-out rule (deep sweeps & audits)

06:00 is off-peak and Opus quota is abundant. **Do not be shy about fanning
out.** Whenever a playbook runs a deep sweep or audit (A4 deep pass, B, C
full pass, E, H), launch **6–12 parallel read-only Claude Opus lenses** in one
background batch. `--pool auto` (the default) paces launches by live +
predicted headroom (`scripts/pool-scheduler.mjs`), not a static cap:

```bash
node scripts/run-batch.mjs --pool auto --job-kind coding-worker \
  --job 'b-engine=node scripts/dispatch-worker.mjs --tier standard --mode research --prompt-file <brief>' \
  --job 'e-drift-foundry=node scripts/dispatch-worker.mjs --tier standard --mode research --worktree ~/foundry --prompt-file <brief>' \
  ...   # 6–12 jobs total
```

- **Cover all three layers:** `guardian` (`src/`, `scripts/`, `.agents/skills/`),
  `foundry` (`~/foundry`, via `--worktree ~/foundry`), and test/CI
  (`tests/`, `scripts/worker-gate.sh`, `scripts/run-fast-tests.sh`,
  `.github/workflows/`). Split a playbook's scope into narrow lenses rather
  than one broad lens. Narrow lenses return sharper, grep-provable rows.
- **Combine playbooks.** When B, C, E, and H are all due, put their lenses in
  one batch (for example 6 B slices, 2 C lenses, 2 E lenses, 2 H lenses =
  12 jobs).
- **Still bounded:** every lens is `--mode research` (read-only), gets a
  narrow scope plus the structured metrics only, and returns a ≤30-line
  structured table. No raw logs, bodies, test strings, or secrets
  (AGENTS.md *Gemini Coding Guidelines*). `exit 42` follows the normal ladder.
- **Step 0 still wins for heavy work.** If a P0 or release wave is busy, the
  fan-out waits for the next 06:00 (the nightly `$0` checks still run). Quota is abundant; merge bandwidth is not.

## 0. Busy / P0 guardrail (always first, ~1s)

Before doing anything heavy, check whether a P0 recall or release wave is live:

```bash
node -e '
const fs=require("fs"),os=require("os"),p=require("path");const S=process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo");
const r=Object.values(JSON.parse(fs.readFileSync(p.join(S,"worker-registry.json"),"utf8")).workers||{}).filter(w=>w.status==="running");
const q=(()=>{try{return JSON.parse(fs.readFileSync(p.join(S,"merge-queue-state.json"),"utf8")).queue?.ready?.length||0}catch{return 0}})();
const red=fs.existsSync(p.join(S,"main-red.lock"));const pr=fs.readFileSync(p.join(S,"priorities.md"),"utf8").split("<!-- AUTO:LIVE-END -->").pop();
console.log(JSON.stringify({runningWorkers:r.length,mergeReady:q,mainRed:red,p0Open:/\bP0\b|release cut|RELEASE/.test(pr)}))'
```

- **Busy** means any of: `runningWorkers > 0` on a P0 or release stream,
  `mergeReady > 0`, `mainRed`, or an open P0 / release item in the curated
  (non-AUTO) part of `priorities.md`. When busy, **defer Playbook B, the deep
  lenses, and fix dispatch to the next 06:00**. Always run the nightly `$0`
  A–H checks and write their log lines. Never queue hygiene branches ahead of P0 merges, and
  never consume merge bandwidth that P0 work needs (AGENTS.md *Meta-process*
  §7).
- **Never touch** `src/server/kernel/*`, any confirmation-kernel file
  (`scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE`), or the
  telemetry privacy surface (`src/server/orchestration/telemetry/*`,
  `tests/telemetry-privacy.test.ts`, AGENTS.md *Telemetry privacy invariant*).
  If a lens or slice flags something there, record it in the ledger as
  `kernel-review-needed` or `telemetry-owner-needed` and leave the code alone.
  That work goes through the R3-05 lane or the telemetry owner, never this
  skill.
- Never push, never touch `main` directly. Every change lands through
  `scripts/merge-stream.sh <branch>`.

## Playbook A — Telemetry-grounded velocity retro (daily)

### A1. Structured metrics check (~1s, `$0` LLM, zero raw logs)

Run this check from a repo checkout (it reads `scripts/unwired-baseline.json`
and `git`). It parses **only** structured state: `worker-registry.json`
fields, one-line `worker-gate:` / `run-fast-tests:` / `run-static-checks:`
summary lines from merge logs, and `type` counts plus `swarm` `add` call
arguments from the room transcript. It never prints bodies, prompts, briefs,
diffs, or test output (`unjustified_gemini_spawns` reports worker names only).
Set `RETRO_HOURS=168` for the weekly run.
`KOVO_ROOM_TRANSCRIPT` is the room's `transcript.jsonl` and is optional
(skipped when unset or missing).

```bash
node -e "$(cat <<'JS'
const fs=require('fs'),path=require('path'),cp=require('child_process');
const S=process.env.KOVO_STATE_DIR||path.join(require('os').homedir(),'.config/kovo');
const H=+(process.env.RETRO_HOURS||24),T0=Date.now()-H*36e5;
const q=(a,p)=>{if(!a.length)return 0;const s=[...a].sort((x,y)=>x-y);return s[Math.min(s.length-1,Math.floor(p*s.length))]};
// workers: exit-42 rate + straggler ratio from the registry (never the raw worker-logs)
const W=Object.values(JSON.parse(fs.readFileSync(path.join(S,'worker-registry.json'),'utf8')).workers||{})
  .filter(w=>w.finishedAt&&Date.parse(w.finishedAt)>=T0);
const dur=W.map(w=>(Date.parse(w.finishedAt)-Date.parse(w.startedAt))/6e4),p50=q(dur,.5),p90=q(dur,.9);
const e42=W.filter(w=>w.exitCode===42).length;
// merge gate: summary lines only; flake = fast-test FAIL (no static FAIL) then same-branch PASS within 20 min
const D=path.join(S,'merge-logs'),runs=[];
for(const f of fs.existsSync(D)?fs.readdirSync(D):[]){const st=fs.statSync(path.join(D,f));if(st.mtimeMs<T0)continue;
  const L=fs.readFileSync(path.join(D,f),'utf8').split('\n').filter(l=>/^(worker-gate|run-fast-tests|run-static-checks): (PASS|FAIL)/.test(l));
  const g=L.find(l=>l.startsWith('worker-gate:'));
  if(g)runs.push({b:f.replace(/-\d{8}T.*$/,''),t:st.mtimeMs,pass:/: PASS/.test(g),
    stat:L.some(l=>/^run-static-checks: FAIL|FAIL-FAST/.test(l)),test:L.some(l=>/^run-fast-tests: FAIL/.test(l))})}
runs.sort((a,b)=>a.t-b.t);let fl=0;
runs.forEach((r,i)=>{const n=runs.slice(i+1).find(x=>x.b===r.b);if(r.test&&!r.stat&&n&&n.pass&&n.t-r.t<12e5)fl++});
// room transcript: event-type counts + unjustified_gemini_spawns (OPUS-GUARD: swarm add, model gemini-*,
// not a read-only c*-carbon/c*-neon seat, brief lacks exit=42 + worker-logs/*.log + *.kovo-handoff.json)
const tx={},TP=process.env.KOVO_ROOM_TRANSCRIPT,hasTx=!!(TP&&fs.existsSync(TP)),ugW=[],ugSeen=new Set();
const adds=(v,o=[])=>{if(typeof v==='string'&&/^\s*\{/.test(v)){try{v=JSON.parse(v)}catch{return o}}
  if(v&&typeof v==='object'){if(v.action==='add'&&/^gemini-/i.test(String(v.model||'')))o.push(v);else for(const c of Object.values(v))adds(c,o)}return o};
const proven=a=>{const b=JSON.stringify(a);return/\bexit=42\b/.test(b)&&/worker-logs\/[^\s"'`]+\.log\b/.test(b)&&/[^\s"'`]+\.kovo-handoff\.json\b/.test(b)};
if(hasTx)for(const l of fs.readFileSync(TP,'utf8').split('\n')){try{const e=JSON.parse(l);
  if(Date.parse(e.timestamp||e.ts||0)>=T0){const k=e.type||e.kind||'?';tx[k]=(tx[k]||0)+1;
    for(const a of adds(e)){const n=String(a.name||'?'),id=JSON.stringify(a);if(ugSeen.has(id))continue;ugSeen.add(id);
      if(/^c[\w-]*-(carbon|neon)$/i.test(n)&&a.workspace!=='share')continue;if(!proven(a))ugW.push(n)}}}catch{}}
const sh=c=>{try{return cp.execSync(c,{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:2e4})}catch(e){return String(e.stdout||'')}};
const pend=+(sh('node scripts/check-kernel-review.ts --list-pending').match(/\((\d+) open kernel post-reviews?/)||[,-1])[1];
const nb=j=>{try{const b=JSON.parse(j);return['baselinedExports','ticketedAdditions','keepUnwired'].reduce((s,k)=>s+(b[k]||[]).length,0)}catch{return NaN}};
const old=sh(`git rev-list -1 --before=${H}.hours main`).trim();
const ub=nb(fs.readFileSync('scripts/unwired-baseline.json','utf8'))-(old?nb(sh(`git show ${old}:scripts/unwired-baseline.json`)):NaN);
const m={hours:H,workers:W.length,exit42Pct:+(W.length?100*e42/W.length:0).toFixed(1),p50Min:+p50.toFixed(1),p90Min:+p90.toFixed(1),
  p90p50:+(p50?p90/p50:0).toFixed(2),gateRuns:runs.length,gatePass:runs.filter(r=>r.pass).length,staticFails:runs.filter(r=>r.stat).length,
  testFails:runs.filter(r=>r.test).length,flakes:fl,flakePct:+(runs.length?100*fl/runs.length:0).toFixed(1),
  postReviewPending:pend,unwiredBaselineDelta:ub,unjustified_gemini_spawns:hasTx?ugW.length:null,
  unjustifiedGeminiWorkers:[...new Set(ugW)].slice(0,20),transcript:tx};
const bad=[m.exit42Pct>=5&&'exit42',m.flakePct>=2&&'flakes',m.p90p50>=2.5&&'stragglers',
  m.postReviewPending!==0&&'post-review',!(m.unwiredBaselineDelta<=0)&&'unwired-growth',
  m.unjustified_gemini_spawns>0&&'unjustified-gemini'].filter(Boolean);
console.log(JSON.stringify({...m,status:bad.length?'ANOMALY':'GREEN',anomalies:bad}));
JS
)"
```

### A2. Health thresholds (all must hold for GREEN)

| Metric | Green | Anomaly lens |
| :--- | :--- | :--- |
| `exit42Pct` (Tier 2 handoffs / finished workers) | `< 5%` | `workers/stragglers` |
| `flakePct` (fast-test FAIL → same-branch PASS ≤20 min, no static fail / gate runs) | `< 2%` | `merge/flakes` |
| `p90p50` (worker wall-clock p90 / p50) | `< 2.5x` | `workers/stragglers` + `coordinator/kovo-worker-1` |
| `postReviewPending` (`check-kernel-review.ts --list-pending`) | `0` (`-1` = check failed → anomaly) | report only (R3-05 lane owns it) |
| `unwiredBaselineDelta` (`scripts/unwired-baseline.json` entries vs `main` `RETRO_HOURS` ago) | `<= 0` | Playbook B (`scripts/skills` + owning slice) |
| `unjustified_gemini_spawns` (room-transcript `swarm` `add` calls with `model` `gemini-*` whose worker name is not a read-only `c*-carbon`/`c*-neon` seat and whose brief does not cite `exit=42` + the `worker-logs/…log` path + the `.kovo-handoff.json` path; `null` = no transcript) | `0` (**`> 0` trips the morning anomaly card**) | `coordinator/kovo-worker-1` (orchestration waste) + card lists `unjustifiedGeminiWorkers` |

Static `FAIL-FAST` guards (kernel-guards ratchet, unwired-export, trailer lint)
are deterministic worker errors, not flakes. Count them in `staticFails`. If
one guard keeps recurring, it is a skill or brief gap. Route it to the
`coordinator/kovo-worker-1` lens.

`unjustified_gemini_spawns` enforces the `coordinator/SKILL.md` *HARD BAN — no
Gemini implementation spawn without `exit=42` proof* (mirrored in
`room-manager` §3). There are no "quick/tiny/doc/non-kernel" exemptions in the
count. One-shot Neon High consults stay uncounted only when spawned read-only
as `consult-neon`. Always set `KOVO_ROOM_TRANSCRIPT` on the nightly run; a
`null` value means the guard did not run and is logged as `n/a`. On a trip, the
card names the workers (never their briefs) and recommends re-routing each
still-live stream to `scripts/dispatch-worker.mjs --tier standard --fallback
handoff`.

### A2b. `$0` 5-tripwire velocity gate (daily 06:00 retro + 6h Velocity Kaizen cron)

Run `node scripts/velocity-gate.mjs --json` (default `--window-hours 6`; use
`--window-hours 24` inside the daily retro) both in Playbook A and in the
6-hour Velocity Kaizen cron (`0 */6 * * *`). It reads only structured
telemetry (merge-log status lines, `main-red.lock` age, worker-log
`POOL_WAIT`/`POOL_FLOOR` markers, `scripts/fast-test-timings.json`), never
raw bodies. Missing telemetry is `sampleCount: 0`, which is green.

| Tripwire | Trips when |
| :--- | :--- |
| `merge_median_sec` | `>= 3` merges and median `elapsed` `> 75s` |
| `merge_bounce_rate` | `>= 4` merges and `GATE_FAILED`/`BASE_MOVED`/`CONFLICT` share `> 0.20` |
| `red_lock_stall_min` | `main-red.lock` held (+ GHA `timed_out` minutes unless `--skip-gh`) `> 10m` |
| `pool_saturation_rate` | `>= 4` worker logs and `POOL_WAIT`/`POOL_FLOOR` share `> 0.30` |
| `slow_fast_test_sec` | slowest fast-test file `> 15s` (excludes `// @isolated`, `tests/ui/`, `allowSlow`) |

- **`action === "GREEN"`:** stay **100% silent**. Spend `$0` LLM and make
  ZERO edits to `scripts/`.
- **`action === "TRIPPED"`:** yield (log only) while a P0 release cut or an
  active big-bang cutover is in flight. Otherwise dispatch **ONE** targeted
  Opus fix (`scripts/dispatch-worker.mjs --tier standard`) scoped strictly to
  the exact tripped metric `id` and its `detail`. If the fix would change core
  merge/CI policy (merge-stream gating, red-lock rules, pool sizing), surface
  one `<pino-action>` proposal card instead of dispatching.

### A3. Green night (ALL of A–H green): silent

Append exactly **6 lines** to `~/.config/kovo/priorities.md` under a
`## Hygiene retro log` heading **below** `<!-- AUTO:LIVE-END -->`. Create the
heading if it is missing. Never write inside the AUTO:LIVE markers.

```text
- 2026-12-04 06:00 retro GREEN (24h): workers=<n> exit42=<x>% p50/p90=<a>/<b>m (<r>x)
  gate: runs=<n> pass=<n> static=<n> test=<n> flakes=<n> (<x>%)
  kernel post-review pending=0 · unwired-baseline delta=<d> · unjustified_gemini_spawns=<0|n/a>
  transcript: <top 3 event types with counts, or "n/a">
  nightly A–H: A=ok B=ok C=ok D=ok E=ok F=ok G=ok H=ok · C2 isolated=<n>/<fast> · F GC=<GB> local/w1 · G farm=<up>/3 cassettes=<pass>/<n>
  next: <Playbook B due date | deferred (P0 busy)>
```

Keep only the most recent 7 entries (42 lines) and trim older ones. **Post
nothing to chat** (room-manager B2: no change, no message).

### A4. Anomaly (A red, or any of B–H red): lenses, auto-fix, one card

Steps 1–2 are A's own lenses and flake fixes. Reds from B–H take their
playbook's fix path (nightly sweep table) in the same batch and fold into the
same step-3 card.

1. **Dispatch the lenses in parallel** as one background batch. Each lens is
   read-only (`--mode research`) and gets only the metrics JSON plus the lens
   brief. Do not paste logs into the brief.

   ```bash
   node scripts/run-batch.mjs --pool auto --job-kind coding-worker \
     --job 'retro-stragglers=node scripts/dispatch-worker.mjs --tier standard --mode research --prompt-file <brief-stragglers>' \
     --job 'retro-flakes=node scripts/dispatch-worker.mjs --tier standard --mode research --prompt-file <brief-flakes>' \
     --job 'retro-coord=node scripts/dispatch-worker.mjs --tier standard --mode research --prompt-file <brief-coord>'
   ```

   | Lens | Question | Returns (structured, ≤30 lines) |
   | :--- | :--- | :--- |
   | `workers/stragglers` | Why did the p90 workers or the `exit 42` handoffs take long or stop? Look at brief scope, file lease size, cold `tsc`, OOM, and safety-stop class. | `{branch, durMin, cause class, fix lease}` |
   | `merge/flakes` | Which test files went FAIL→PASS without a code change? Is the cause order, time, port, shared state, or a timeout? | `{test file, failure class, root-cause file:line, proposed deterministic fix}` |
   | `coordinator/kovo-worker-1` | Look for orchestration waste: lockstep straggler waits, serial merges, gates run twice, idle dispatch gaps, recurring static `FAIL-FAST` brief gaps, and `kovo-worker-1` warm-farm idle or utilization. | `{waste class, minutes lost, rule or skill edit to propose}` |

   Lenses may grep their own log slices internally. They return only the
   structured summary, with zero raw bodies, test strings, or secrets
   (AGENTS.md *Gemini Coding Guidelines*). An `exit 42` lens follows the normal
   ladder.

2. **Auto-fix concrete gate flakes.** For each `merge/flakes` row that has a
   concrete root cause (file:line plus a deterministic fix), dispatch one
   implement worker on `agents/fix-gate-flake-<slug>` with a `fix(gate):` /
   `test(worker-gate):` commit. Fix the mechanism: deterministic ordering,
   isolated state, injected clocks. Do not bump timeouts or add retries, and
   do not quarantine unless the fix is not tractable. Any quarantine follows
   the `tests/QUARANTINE.json` rules. Gate-repair commits are **`tests/` only**
   unless they carry `Kernel-change:` + `Reviewed-by:` (R3-05 §4). Merge them
   through `scripts/merge-stream.sh` only when the P0 queue is empty.
   Stragglers and coordinator findings are **proposals**, not auto-fixes.

3. **Surface exactly one morning card**, unfenced in the real message. It
   folds the coupled choices into a single decision. Set `supersedes` to
   yesterday's retro card if it is still open. Illustrative shape:

   ```xml
   <pino-action tag="RETRO-2026-12-04" question="06:00 retro: flakes 15.6%, p90/p50 2.8x, exit42 5%. Apply?" supersedes="RETRO-2026-12-03">
     <option key="a" recommended>Merge the 2 flake fixes + adopt the 1 proposed pacing rule</option>
     <option key="b">Merge the flake fixes only</option>
     <option key="c">Hold everything until the P0 wave lands</option>
   </pino-action>
   ```

   Also append the 6-line log entry (status `ANOMALY`, anomaly list on
   line 1, `<letter>=RED` on the nightly A–H line).

## Playbook B — 6-slice vestigial code & dead-path sweep (B0 nightly; sweep weekly / post-milestone / on red)

Run Playbook B only when Step 0 reports not busy and `main` is green
(`main-red.lock` clear, last merge-gate PASS).

1. **Dispatch 6–12 parallel read-only Opus slices** (`--mode research`, one
   `run-batch.mjs --pool auto` batch). Each slice reads only its scope.
   Split a large slice (for example `engine` or `tests`) into two narrower
   lenses, and add a `foundry` slice (`--worktree ~/foundry`) for `~/foundry/scripts/`:

   | Slice | Scope |
   | :--- | :--- |
   | `engine` | `src/server/engine*/`, planners, Lead Market / hunters |
   | `verify` | `src/server/verify/`, oracles, choreography (kernel files are **report-only**) |
   | `core/discovery` | discovery, surface / route enrichment, protocol codecs |
   | `orchestration/ui` | `src/server/orchestration/` (telemetry **excluded**), `src/components/`, RPC |
   | `scripts/skills` | `scripts/`, `.agents/skills/`, `scripts/unwired-baseline.json` |
   | `tests` | `tests/` orphan suites, dead fixtures, stale `QUARANTINE.json` entries |

2. **Mandatory grep-caller proof.** A slice may not list a symbol without
   proof. Each candidate carries the exact `grep -rn` / `check-unwired`
   (`reachability.testOnlyKeys`) evidence and is classified into one tier:
   - **Tier A — 0 live callers:** no production importer or caller (test-only
     or none). Dynamic/string dispatch, prompt/skill references, RPC
     selectors, and `keepUnwired` entries were checked and none matched.
     Deletable.
   - **Tier B — dual-path:** two mechanisms doing one job (AGENTS.md *Systemic
     fixes* §2). Name the authoritative path, the legacy path, the flag gating
     it, and the static guard needed to retire it.
   - **Tier C — dead flags / docs:** env flags that are always on or always
     off, defaults that are never read, and docs, skills, or prompts that
     describe removed behavior.

   Slices return a structured table `{tier, symbol, file:line, proof,
   est LOC}` with no code bodies.

3. **Update `~/.config/kovo/vestigial-ledger.md`.** This is an append/merge
   ledger outside the repo with one row per candidate:
   `id · tier · file:line · proof cmd · first-seen · status (open | batched | deleted | rejected: <why>)`.
   Dedupe against existing rows. Re-verify the proof of every `open` row each
   sweep and close rows that no longer hold.

4. **Propose bounded Tier-A deletion batches**, on green `main` only. Use one
   `<pino-action>` card that offers ≤3 batches. Each batch has disjoint file
   leases, a budget of ≤~1.5k deleted LOC, and one `agents/vestigial-<slice>-<n>`
   branch. After approval, each worker deletes, prunes
   `scripts/unwired-baseline.json` / fixture inlines (see the dead-code
   cascade notes in memory), validates with targeted tests,
   `npx tsc --noEmit --incremental`, `bash scripts/worker-gate.sh --preflight`,
   and `bash scripts/sim-gate.sh`, and merges via `scripts/merge-stream.sh`.
   Tier B goes out as a refactor ticket with reviewer sign-off (*Systemic
   fixes* §6). Tier C items ride along in the slice's batch only when they are
   pure doc or flag removals with a guard. Any change to kernel or telemetry
   files is excluded from the batches and stays in the ledger (Step 0).

## Playbook C — Test suite health (C1–C4 `$0` checks nightly; lens pass weekly / on red)

Goal: keep the fast gate fast and trustworthy. **Never weaken a kernel,
verdict, or `0`-FP assertion to make a test faster or greener.** Any
`confirmed`/verdict flip or TP/FP fixture edit needs the R3-05 §4
`Verdict-flip:` trailer and stays out of this playbook's batches.

1. **C1 — Top-5 slowest fast tests (`>10s`).** Read the host timing history
   (per-file ms, falls back to the checked-in seed):

   ```bash
   node -e 'const fs=require("fs"),os=require("os");const p=process.env.FAST_TEST_TIMINGS_PATH||os.homedir()+"/.cache/kovo/fast-test-timings.json";
   const f=JSON.parse(fs.readFileSync(fs.existsSync(p)?p:"scripts/fast-test-timings.json","utf8")).files;
   console.log(JSON.stringify(Object.entries(f).filter(([,ms])=>ms>1e4).sort((a,b)=>b[1]-a[1]).slice(0,5)))'
   ```

   Each `>10s` file gets one lens row `{file, ms, cost class (real sleep |
   Chromium | cold tsc | serial fixture setup | fuzz iterations), proposed fix}`.
   Fix the mechanism (inject clocks, share fixtures, shrink fuzz to a seeded
   corpus with the full sweep in `sim-gate`), never the assertion.
2. **C2 — Isolated vs batched census.** Run
   `node scripts/lib/fast-test-batches.mjs --json` and log `fastFiles`,
   `isolated`, `batched`, and the top 3 `byReason` counts. Flag any increase in
   `isolated` against last week's log line. Propose batching for files that
   are isolated only for `slow` or `global:*` reasons with a scoped,
   self-restoring fix (one `agents/test-batch-<slug>` lease per file group).
3. **C3 — New flakes within 24h (daily).** From merge logs, extract only
   per-file failure names (`  FAIL tests/<file>.test.ts`) and pair each with a
   same-branch PASS ≤20 min later, without printing anything else:

   ```bash
   node -e 'const fs=require("fs"),p=require("path"),os=require("os");const D=p.join(process.env.KOVO_STATE_DIR||p.join(os.homedir(),".config/kovo"),"merge-logs"),T0=Date.now()-864e5,c={};
   for(const f of fs.readdirSync(D)){const st=fs.statSync(p.join(D,f));if(st.mtimeMs<T0)continue;
   for(const m of fs.readFileSync(p.join(D,f),"utf8").matchAll(/^\s+FAIL (tests\/[\w./-]+\.test\.ts)/gm))c[m[1]]=(c[m[1]]||0)+1}
   console.log(JSON.stringify(c))'
   gh run list --workflow verify.yml --status failure --limit 20 --json databaseId,headBranch,createdAt,conclusion
   ```

   Any file not already on a fix branch or in `tests/QUARANTINE.json` goes to
   the `merge/flakes` lens and the A4 step 2 auto-fix path (`tests/` only,
   deterministic fix, no timeouts or retries).
4. **C4 — Dead / never-run tests.** A lens lists `tests/**/*.test.ts` files
   that no runner discovers (not in fast discovery, `sim-gate.sh`, the UI
   suites, or a CI workflow), `QUARANTINE.json` entries past their expiry
   (`bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json`),
   and suites whose only cases are `skip`/`todo`. Rows go to the Playbook B
   ledger as Tier C. A dead test that guards a kernel or `0`-FP property is
   **re-wired**, never deleted.

## Playbook D — Downward baseline ratchet (D0 nightly; ratchet after deletions / weekly / on slack)

Goal: repo complexity only goes down. After any deletion batch merges (and on
the Monday run), tighten each baseline on one `agents/ratchet-<date>` branch:

| Baseline | Tighten with | Proof it is tighter |
| :--- | :--- | :--- |
| `scripts/unwired-baseline.json` | `node scripts/check-unwired.ts --write-baseline` (removal-only) | entry count drops; `node scripts/check-unwired.ts` green |
| `scripts/size-baseline.json` | `node scripts/check-function-growth.ts --write-baseline` (shrink-only) | `--baseline` green; no `prune-fail` |
| `check-empty-catch.ts` `BASELINE_EMPTY_CATCH_BY_FILE` | lower each per-file count to the "retired" count `node scripts/check-empty-catch.ts` prints; drop zeroed keys | `BASELINE_EMPTY_CATCH_TOTAL` drops; check green |

- **Removal-only.** Never raise a count or add an entry in this playbook. Any
  growth needs a `Split-ticket:` / `--allow-add-with-ticket` path owned by the
  feature stream, not hygiene.
- Keep edits line-neutral where a file sits at a ledger fingerprint or size
  cap (see the static-gate gotchas in memory). Record a moved file in
  `scripts/path-moves.json` rather than dropping its baseline entry.
- Log the before/after totals in the retro log line. Validate with
  `bash scripts/worker-gate.sh --preflight` and merge via
  `scripts/merge-stream.sh` only when the P0 queue is empty.

## Playbook E — Prompt ↔ runtime ↔ skill drift audit (E0 nightly; lenses weekly / after schema/prompt merges / on red)

Goal: catch stale tool names, dead caps, and wrong descriptions before they
waste scan budget. Run as **3–4 parallel read-only Opus lenses** (fan-out
rule):

| Lens | Source of truth (runtime) | Checked against |
| :--- | :--- | :--- |
| `tool-schemas` | tool names, params, and caps registered in `src/server/engine/live-turn-driver.ts` and the handlers it routes to | tool lists and examples in `src/server/engine/prompt-views.ts` and `src/server/runtime/agent/agent-prompts.ts` |
| `prompts` | budgets and ceilings in `src/server/run-safety-budgets.ts`, receipt stages, RPC selectors | every numeric cap, stage name, and selector quoted in prompt text |
| `skills` | the same runtime surfaces | `.agents/skills/*/SKILL.md`; cited script paths and flags are Playbook H3's job |
| `foundry` (optional) | `~/foundry/scripts/*.sh` usage blocks | flags cited in guardian skills and AGENTS.md |

- Each row is `{surface, file:line, drift class (stale tool name | removed
  param | dead cap | wrong cap value | wrong description | missing tool),
  runtime proof file:line}`. No prompt bodies in the return.
- Fix drift by changing the prompt or skill to match the runtime, in one batch
  that keeps `tests/sys-contract-canary.test.ts` green (AGENTS.md *Systemic
  fixes* §3). Add a canary assertion when the drift class was not already
  guarded.
- Option 7 system prompts must stay byte-stable (prompt-stability gotchas in
  memory). Drift there is a proposal in the morning card, not an auto-fix.

## Playbook F — Every pool node: worktree / Docker / log GC (daily)

Goal: reclaim disk and remove stale state without ever touching live work.
Dry-run first, print counts only, then delete.

1. **Merged branches:** `git branch --merged main --list 'agents/*'` minus any
   branch in `worker-registry.json` with `status: "running"` or a queued
   merge. Delete with `git branch -d` (never `-D`).
2. **Orphaned worktrees:** `git worktree prune`, then for each `/tmp/wt-*` in
   `git worktree list`, remove it (`git worktree remove`, no `--force`) only
   when its branch is merged or deleted, it has no uncommitted changes, and no
   running worker owns it. Never touch `~/.cache/kovo/merge-slots/*`.
3. **Logs older than 14 days:** `find ~/.config/kovo/{worker-logs,merge-logs,merge-queue-logs} -type f -mtime +14`
   (count, then `-delete`). Run the A1 check first so the retro window never
   loses data.
4. **Docker:** `docker builder prune --filter until=168h -f` and
   `docker image prune -f` (dangling only). Never prune volumes, the warm-farm
   containers, or tagged `kovo*:local-dev` images.
5. **Every remote pool node** (iterate `node scripts/pool-scheduler.mjs status --json`
   `.nodes[]` where `name != "local"` — today `kovo-worker-1` and `kovo-worker-2`;
   never a hardcoded host list): run the same steps over BatchMode SSH
   (`ssh -o BatchMode=yes -- <node> '<cmd>'`; Docker GC via
   `node scripts/pool-scheduler.mjs gc [--node-name <node>] --dry-run` first), extended through
   `foundry/scripts/remote-lab-exec.sh` when a subcommand exists. Also clear
   bundle/result `mktemp` dirs older than 14 days. Never delete under the
   warm-farm dir (`~/warm-farm`) except via `warm-oss-farm.sh down --purge`.
6. **Capacity:** `df -P /` free `>= 15%` on each host, and
   `node scripts/pool-scheduler.mjs status --json` shows every pool node
   `online` (an `offline` node silently shrinks batch capacity).
7. Log `{branchesDeleted, worktreesRemoved, logsDeleted, dockerReclaimedGB}`
   per host in the retro log line. No card unless a step was refused
   (dirty worktree, owner unknown), disk is below `15%` free, or a pool node
   is offline.

## Playbook G — Warm-farm & `$0`-cassette freshness (daily)

Goal: the 2–3 min inner loop (AGENTS.md *Meta-process* §4, §6) is ready
before anyone needs it.

1. **Warm farm healthy:**
   `foundry/scripts/warm-oss-farm.sh status --json`, run on the node from its
   foundry checkout (`ssh -o BatchMode=yes -- <node> …`),
   on each headless node; the 4+4 split lives in `~/.config/kovo/warm-farm-topology.json`
   (`appToNode`). Expect every app mapped to that node up and healthy, with
   standing containers `<= maxStandingContainers` (pulse `CONTAINERS_OVER_CAP`). A down
   or unhealthy target gets one `warm-oss-farm.sh up --targets <app>` retry,
   then a `reset --target <app>`. A second failure goes on the card.
2. **`kovo:local-dev` matches `origin/main`:** after `git fetch origin main`,
   compare `docker image inspect kovo:local-dev --format '{{.Created}}'` on
   `kovo-worker-1` with the newest `origin/main` commit touching `src/`,
   `worker/`, `Dockerfile`, or `package*.json`
   (`git log -1 --format=%cI origin/main -- src worker Dockerfile package.json package-lock.json`).
   If the image is older, sync with `remote-lab-exec.sh --host kovo-worker-1 --sync-repo`
   and rebuild through the `--local-images` path. Never pull GHCR images for
   this (release cuts only).
3. **Committed cassettes green in `$0` playback:**
   `node --test tests/sim/v9-cassette-replay.test.ts tests/sim/recall-default-on-replay.test.ts`
   (~3s, no network, no model calls), or the full `bash scripts/sim-gate.sh`.
   A red replay means runtime drifted from a recorded cassette. Route it to
   the `merge/flakes` lens as a deterministic regression (find the commit
   range). Never re-record over it until the cause is known. Keep the
   `<= 8` cassette / `<= 100 KB` bloat caps.
4. Log `{farm: up/total, imageFresh, cassettes: pass/total}` in the retro log
   line. Silent when all three are green.

## Playbook H — Meta-hygiene: `AGENTS.md` & `.agents/skills/**` dedup, byte budget & drift (H1 + H3 nightly; H2/H4 weekly / post-milestone / on red)

Goal: every agent loads `AGENTS.md` and these six skills, so they must stay
small, non-contradictory, and point only at things that still exist. Scope is
`AGENTS.md` plus `.agents/skills/{coordinator,room-manager,max-throughput,hygiene-and-retro,council-plan,release-kovo}/SKILL.md`.
Playbook E owns prompt ↔ runtime drift (tool names, caps, selectors). H owns
doc ↔ doc duplication and citations of repo paths, scripts, and flags. Run H1
and H3 inline (`$0`, ~1s each). Run H2 as **2–3 read-only Opus lenses** in
the 06:00 fan-out batch (for example `h-dedup-agents-vs-coord-room`,
`h-dedup-agents-vs-other-skills`, and `h-conflicts`).

1. **H1 — `AGENTS.md` byte budget.** `agy` truncates `AGENTS.md` near
   ~24 KB and silently drops its bottom sections, so
   `node scripts/check-agents-md-size.ts` fails the gate closed above
   **22528 bytes**. Log the headroom and per-skill sizes:

   ```bash
   node -e 'const fs=require("fs"),S=["coordinator","room-manager","max-throughput","hygiene-and-retro","council-plan","release-kovo"],b=fs.statSync("AGENTS.md").size;
   console.log(JSON.stringify({agentsMd:b,cap:22528,headroom:22528-b,warn:b>=21000,over:b>22528,skills:Object.fromEntries(S.map(n=>[n,fs.statSync(`.agents/skills/${n}/SKILL.md`).size]))}))'
   ```

   - `over` means `worker-gate` is red for every branch that touches
     `AGENTS.md`. Treat it as Step 0 busy: dispatch the diet branch first.
   - `warn` (`>= 21000` bytes) means the next H run **must** propose a
     net-negative `AGENTS.md` diet. Move orchestrator-only content to
     `room-manager` / `coordinator` behind a one-line pointer, collapse H2
     duplicates, and drop H3 stale lines. Never trim by deleting a rule
     outright (H4).
   - Also log week-over-week skill growth. A skill that grew `> 15%` with no
     new playbook or stage gets an H2 lens pass.
2. **H2 — Duplicated or conflicting rules (single source of truth).** Each
   rule has exactly one owner, which holds the full text. Every other file
   carries at most a pointer (`see AGENTS.md *Section* §n` or
   `room-manager §6`):

   | Owner | Rules it owns |
   | :--- | :--- |
   | `AGENTS.md` | every-worker invariants: defensive framing, credentials, telemetry privacy, flip gate, R3-05 kernel lane, systemic fixes, meta-process, coding/UI guidelines |
   | `room-manager` | hill-climb consult, push cadence, parallelization, parallel pulse, room hosting, Opus-first ladder, `<pino-action>` cards, critical-path focus |
   | `coordinator` | dispatch ladder mechanics, merge queue, stream leases |
   | `max-throughput`, `council-plan`, `release-kovo`, `hygiene-and-retro` | their own workflow only; they cite `AGENTS.md` invariants and never restate them |

   Lenses return `{class (duplicate | conflict | orphan-pointer), rule,
   locations file:line, owner, action (pointer | delete-copy | fix-pointer |
   card)}`, with no rule bodies. A **duplicate** collapses to the owner. A
   **conflict** (a different number, order, tier, flag, or trailer for the
   same rule) is never auto-resolved. If the runtime or gate script settles
   it (cite `file:line`), match that. Otherwise it goes on the card, and on
   safety, telemetry, kernel, or `0`-FP rules the **stricter reading stays
   in force** until a human decides.
3. **H3 — Stale citations.** Find backticked repo paths that no longer exist
   (with the commit that deleted or renamed them) and `--flags` that the
   cited script no longer contains:

   ```bash
   node -e '
const fs=require("fs"),os=require("os"),p=require("path"),{execFileSync:x}=require("child_process");
const F=["AGENTS.md",...["coordinator","room-manager","max-throughput","hygiene-and-retro","council-plan","release-kovo"].map(n=>`.agents/skills/${n}/SKILL.md`)];
const abs=r=>r.startsWith("foundry/")?p.join(process.env.FOUNDRY_DIR||p.join(os.homedir(),"foundry"),r.slice(8)):r;
const ok=r=>{const a=abs(r);return a.includes("*")?fs.globSync(a).length>0:fs.existsSync(a)};
const gone=r=>r.startsWith("foundry/")?"":x("git",["log","-1","--diff-filter=DR","--format=%h","--","*"+r.replace(/\*.*$/,"").replace(/^.*\//,"/")+"*"],{encoding:"utf8"}).trim();
const rows=[];for(const f of F)fs.readFileSync(f,"utf8").split("\n").forEach((l,i)=>{for(const[,s]of l.matchAll(/`([^`]+)`/g)){
 const refs=[...s.matchAll(/(?:^|[\s(=])((?:foundry\/)?(?:scripts|tests|src|worker|\.agents|benchmarks|local-lab|\.github)\/[\w.*\/-]*(?:\.\w+|\*|\/))(?=$|[\s),:])/g)].map(m=>m[1]);
 for(const r of refs)if(!ok(r))rows.push({file:f,line:i+1,kind:"missing-path",ref:r,goneIn:gone(r)});
 const sc=refs.find(r=>/scripts\/[\w.-]+\.(ts|mjs|js|sh)$/.test(r)&&ok(r));
 if(sc)for(const[,fl]of s.matchAll(/\s(--[a-z][\w-]+)/g))if(!fs.readFileSync(abs(sc),"utf8").includes(fl))rows.push({file:f,line:i+1,kind:"unknown-flag",ref:`${sc} ${fl}`})}});
console.log(JSON.stringify({files:F.length,stale:rows.length,rows:rows.slice(0,40)}))'
   ```

   Each row needs a fix: point at the successor (from `goneIn`'s commit or
   `git log --follow`), or delete the line if the workflow itself was
   retired (deleted `benchmark-*.ts` harnesses, old merge commands,
   superseded certify scripts). `foundry/` paths resolve against
   `FOUNDRY_DIR` (default `~/foundry`). Verify a flagged `--flag` with
   `--help` before editing, because the flag may live in a sourced helper.
   Bare-word workflow names outside backticks go to an H2 lens.
4. **H4 — Tighten only, diff-verified.** H proposes **one**
   `agents/meta-hygiene-<date>` branch, never an auto-merge. It must:
   - **never weaken** a safety, telemetry, kernel, or `0`-FP invariant. The
     *Telemetry privacy invariant* and *Independent kernel review lane*
     sections of `AGENTS.md` are **report-only** here (Step 0). Rows that
     touch them go to the telemetry owner or the R3-05 lane;
   - keep `AGENTS.md` bytes **net-negative or equal**. It must never grow;
   - before removing any phrase, `grep -rln '<phrase>' tests scripts` for
     string-pinning tests (`check-agents-md-size`, `release-kovo-skill`,
     `telemetry-privacy`, `r3-kernel-cosmetic-gate`,
     `suite-governance-ratchets`). Move the phrase, never break the pin;
   - pass the **dropped-normative-sentence check** against `main`. Every
     sentence that carries never / must / only / fail-closed / opt-in /
     `0` FP / a governance trailer and vanished from the union of all seven
     files is listed:

     ```bash
     BASE=main node -e '
const fs=require("fs"),{execFileSync:x}=require("child_process"),B=process.env.BASE||"main";
const F=["AGENTS.md",...["coordinator","room-manager","max-throughput","hygiene-and-retro","council-plan","release-kovo"].map(n=>`.agents/skills/${n}/SKILL.md`)];
const RX=/\b(never|must|only|fail[- ]closed|kill-switch|opt-in|default[- ]off|0`? (?:TP\/)?FP|Reviewed-by|Verdict-flip|Kernel-|Expedited-|Post-review|NEVER)\b/i;
const sents=t=>t.replace(/^[ \t]*>[ \t]?/gm,"").replace(/\s+/g," ").split(/(?<=[.;:!?])\s+(?=[A-Z`*(\[\d])|\s(?=\d+\. |- |#+ )/).map(s=>s.replace(/^[-*>#\d. ]+/,"").trim()).filter(s=>s.length>24&&RX.test(s));
const all=get=>new Set(F.flatMap(f=>sents(get(f))));
const before=all(f=>{try{return x("git",["show",`${B}:${f}`],{encoding:"utf8",stdio:["ignore","pipe","ignore"]})}catch{return""}});
const after=all(f=>fs.existsSync(f)?fs.readFileSync(f,"utf8"):"");
const dropped=[...before].filter(s=>!after.has(s));
console.log(JSON.stringify({base:B,normativeBefore:before.size,normativeAfter:after.size,dropped:dropped.length,sample:dropped.slice(0,20).map(s=>s.slice(0,140))}))'
     ```

     `dropped` must be `0`. Otherwise the PR body justifies each listed
     sentence as a duplicate whose owner copy still exists (`file:line`).
     An unjustified drop rejects the batch;
   - validate with `node scripts/check-agents-md-size.ts`,
     `node --test tests/check-agents-md-size.test.ts tests/release-kovo-skill.test.ts tests/sys-contract-canary.test.ts`,
     and `bash scripts/worker-gate.sh --preflight`, then merge via
     `scripts/merge-stream.sh` only when the P0 queue is empty.
5. Log `{agentsMdBytes, headroom, dupes, conflicts, stale, dropped}` in the
   retro log line. Card only on `over`, an unresolved conflict, or a
   proposed diet branch.

## Exit checklist

- [ ] Step 0 ran first. Heavy work was deferred if P0 or release was busy.
- [ ] The nightly `$0` checks ran for ALL of A–H, busy or not. Silent only
      when all eight were green; otherwise one card and Opus fix workers.
- [ ] Metrics came only from the A1 structured check. No raw worker or merge
      logs entered context.
- [ ] All green: 6 log lines and zero chat. Any red: A lenses (if A red),
      concrete fixes dispatched per red playbook, exactly one card.
- [ ] Sweep (if due): 6–12 slices, every candidate has grep proof, the ledger
      is updated, and Tier-A batches are bounded and proposed (not auto-merged).
- [ ] Deep sweeps fanned out broadly: 6–12 read-only Opus lenses via
      `run-batch.mjs --pool auto` across guardian, foundry, and test/CI.
- [ ] C3 new-flake check ran. Weekly: C1 slow files, C2 census, C4 dead tests;
      zero kernel or `0`-FP assertions weakened.
- [ ] D: baselines only moved down (unwired, size, empty-catch).
- [ ] E (if due): drift rows carry runtime proof; fixes keep
      `sys-contract-canary` green.
- [ ] F: GC dry-run counted first; nothing live, unmerged, dirty, or
      merge-slot touched, locally or on `kovo-worker-1`.
- [ ] G: farm, `kovo:local-dev` freshness, and cassette playback logged.
- [ ] H (if due): `AGENTS.md` ≤ 22528 bytes (diet proposed at ≥ 21000);
      duplicates collapsed to one owner; stale citations fixed; diet branch
      shows `dropped: 0` (or a justified owner copy) with no safety,
      telemetry, kernel, or `0`-FP invariant weakened.
- [ ] No kernel or telemetry edits. No pushes. `main` was touched only via
      `merge-stream.sh`.
