---
name: hygiene-and-retro
description: >-
  Daily 06:00 local (off-peak) Hygiene, Vestigial Code Sweep & Productivity
  Retro playbook for the room host / coordinator, also invocable on demand
  ("run hygiene retro", "vestigial sweep", "velocity retro"). Playbook A is a
  telemetry-grounded velocity retro: a ~1s `$0`-LLM structured `node -e`
  metrics check over the worker registry, merge-log summary lines, and the
  room transcript. It stays silent on green days and dispatches 3 read-only
  lenses plus one morning `<pino-action>` card on anomaly. Playbook B is a
  weekly or post-milestone 6-slice vestigial code and dead-path sweep with
  grep-caller proof that feeds `~/.config/kovo/vestigial-ledger.md` and bounded
  Tier-A deletion batches. Always yields to an active P0 recall/release wave.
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
- **Cadence:** Playbook A runs daily. Its deep 3-lens pass runs on an anomaly
  or on the weekly Monday run. Playbook B runs on the Monday 06:00 run, or at
  the next 06:00 after a milestone merge (release cut, P0 acceptance gate
  flips green).
- **On demand:** run the same steps. Step 0 still applies.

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
  (non-AUTO) part of `priorities.md`. When busy, **defer Playbook B and the
  deep lenses to the next 06:00**. You may still run the ~1s Playbook A check
  and write its log lines. Never queue hygiene branches ahead of P0 merges, and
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
summary lines from merge logs, and `type` counts from the room transcript. It
never prints bodies, prompts, diffs, or test output.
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
// room transcript: event-type counts only
const tx={},TP=process.env.KOVO_ROOM_TRANSCRIPT;
if(TP&&fs.existsSync(TP))for(const l of fs.readFileSync(TP,'utf8').split('\n')){try{const e=JSON.parse(l);
  if(Date.parse(e.timestamp||e.ts||0)>=T0){const k=e.type||e.kind||'?';tx[k]=(tx[k]||0)+1}}catch{}}
const sh=c=>{try{return cp.execSync(c,{encoding:'utf8',stdio:['ignore','pipe','ignore'],timeout:2e4})}catch(e){return String(e.stdout||'')}};
const pend=+(sh('node scripts/check-kernel-review.ts --list-pending').match(/\((\d+) open kernel post-reviews?/)||[,-1])[1];
const nb=j=>{try{const b=JSON.parse(j);return['baselinedExports','ticketedAdditions','keepUnwired'].reduce((s,k)=>s+(b[k]||[]).length,0)}catch{return NaN}};
const old=sh(`git rev-list -1 --before=${H}.hours main`).trim();
const ub=nb(fs.readFileSync('scripts/unwired-baseline.json','utf8'))-(old?nb(sh(`git show ${old}:scripts/unwired-baseline.json`)):NaN);
const m={hours:H,workers:W.length,exit42Pct:+(W.length?100*e42/W.length:0).toFixed(1),p50Min:+p50.toFixed(1),p90Min:+p90.toFixed(1),
  p90p50:+(p50?p90/p50:0).toFixed(2),gateRuns:runs.length,gatePass:runs.filter(r=>r.pass).length,staticFails:runs.filter(r=>r.stat).length,
  testFails:runs.filter(r=>r.test).length,flakes:fl,flakePct:+(runs.length?100*fl/runs.length:0).toFixed(1),
  postReviewPending:pend,unwiredBaselineDelta:ub,transcript:tx};
const bad=[m.exit42Pct>=5&&'exit42',m.flakePct>=2&&'flakes',m.p90p50>=2.5&&'stragglers',
  m.postReviewPending!==0&&'post-review',!(m.unwiredBaselineDelta<=0)&&'unwired-growth'].filter(Boolean);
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

Static `FAIL-FAST` guards (kernel-guards ratchet, unwired-export, trailer lint)
are deterministic worker errors, not flakes. Count them in `staticFails`. If
one guard keeps recurring, it is a skill or brief gap. Route it to the
`coordinator/kovo-worker-1` lens.

### A3. Green day: silent

Append exactly **5 lines** to `~/.config/kovo/priorities.md` under a
`## Hygiene retro log` heading **below** `<!-- AUTO:LIVE-END -->`. Create the
heading if it is missing. Never write inside the AUTO:LIVE markers.

```text
- 2026-12-04 06:00 retro GREEN (24h): workers=<n> exit42=<x>% p50/p90=<a>/<b>m (<r>x)
  gate: runs=<n> pass=<n> static=<n> test=<n> flakes=<n> (<x>%)
  kernel post-review pending=0 · unwired-baseline delta=<d>
  transcript: <top 3 event types with counts, or "n/a">
  next: <Playbook B due date | deferred (P0 busy)>
```

Keep only the most recent 7 entries (35 lines) and trim older ones. **Post
nothing to chat** (room-manager B2: no change, no message).

### A4. Anomaly: 3 read-only lenses, auto-fix, one card

1. **Dispatch the lenses in parallel** as one background batch. Each lens is
   read-only (`--mode research`) and gets only the metrics JSON plus the lens
   brief. Do not paste logs into the brief.

   ```bash
   node scripts/run-batch.mjs \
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

   Also append the 5-line log entry (status `ANOMALY`, anomaly list on
   line 1).

## Playbook B — 6-slice vestigial code & dead-path sweep (weekly / post-milestone)

Run Playbook B only when Step 0 reports not busy and `main` is green
(`main-red.lock` clear, last merge-gate PASS).

1. **Dispatch 6 parallel read-only Opus slices** (`--mode research`, one
   `run-batch.mjs` batch). Each slice reads only its scope:

   | Slice | Scope |
   | :--- | :--- |
   | `engine` | `src/server/engine*/`, planners, Lead Market / hunters |
   | `verify` | `src/server/verify/`, oracles, choreography (kernel files are **report-only**) |
   | `core/discovery` | discovery, surface / route enrichment, protocol codecs |
   | `orchestration/ui` | `src/server/orchestration/` (telemetry **excluded**), `src/components/`, RPC |
   | `scripts/skills` | `scripts/`, `.agents/skills/`, `src/skills/*.md` (slice-only reads), `scripts/unwired-baseline.json` |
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

## Exit checklist

- [ ] Step 0 ran first. Heavy work was deferred if P0 or release was busy.
- [ ] Metrics came only from the A1 structured check. No raw worker or merge
      logs entered context.
- [ ] Green: 5 log lines and zero chat. Anomaly: 3 lenses, concrete flake
      fixes dispatched, exactly one card.
- [ ] Sweep (if due): 6 slices, every candidate has grep proof, the ledger is
      updated, and Tier-A batches are bounded and proposed (not auto-merged).
- [ ] No kernel or telemetry edits. No pushes. `main` was touched only via
      `merge-stream.sh`.
