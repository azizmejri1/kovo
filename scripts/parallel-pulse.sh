#!/usr/bin/env bash
# Parallel pulse: what is active, what is mergeable, what is blocked, what is unmeasured.
# Read-only. Coordinator runs it every ~30 minutes (see AGENTS.md "Parallel pulse").
#
# Usage: scripts/parallel-pulse.sh [--json]
set -uo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT" || exit 1

json=0
[[ "${1:-}" == "--json" ]] && json=1
now_epoch="${KOVO_PULSE_NOW_EPOCH:-$(date +%s)}"
case "$now_epoch" in ''|*[!0-9]*) now_epoch="$(date +%s)";; esac
now="$(date '+%Y-%m-%d %H:%M:%S')"
main_rev="$(git rev-parse --short main 2>/dev/null || echo unknown)"
STATE_DIR="${KOVO_GATE_STATE_DIR:-${HOME}/.config/kovo}"
GH_BIN="${KOVO_GH_BIN:-gh}"

# Audit main reflog since guard install / last pulse for non-queue merges.
installed_epoch=0
installed_main_sha=""
guard_stamp="${STATE_DIR}/main-guard-installed"
if [[ -f "$guard_stamp" ]]; then
  installed_epoch="$(awk -F= '/^installed_epoch=/{print $2; exit}' "$guard_stamp" 2>/dev/null || echo 0)"
  installed_main_sha="$(awk -F= '/^main_sha=/{print $2; exit}' "$guard_stamp" 2>/dev/null || true)"
  case "$installed_epoch" in ''|*[!0-9]*) installed_epoch=0;; esac
fi
last_pulse_epoch=0
pulse_stamp="${STATE_DIR}/last-pulse"
if [[ -f "$pulse_stamp" ]]; then
  last_pulse_epoch="$(cat "$pulse_stamp" 2>/dev/null || echo 0)"
  case "$last_pulse_epoch" in ''|*[!0-9]*) last_pulse_epoch=0;; esac
fi
if [[ -n "${KOVO_PULSE_SINCE_EPOCH:-}" ]]; then
  since_epoch="$KOVO_PULSE_SINCE_EPOCH"
elif (( installed_epoch > 0 || last_pulse_epoch > 0 )); then
  since_epoch=$(( installed_epoch > last_pulse_epoch ? installed_epoch : last_pulse_epoch ))
else
  since_epoch=$(( now_epoch - 86400 ))
fi
stop_sha="${KOVO_PULSE_SINCE_SHA:-$installed_main_sha}"

non_queue_rows=""
non_queue_count=0
checked_reflog=0
if git rev-parse --verify refs/heads/main >/dev/null 2>&1; then
  while IFS='|' read -r entry_sha entry_gd entry_subject; do
    [[ -z "${entry_sha:-}" ]] && continue
    checked_reflog=$((checked_reflog + 1))
    if (( checked_reflog > 50 )); then break; fi
    if [[ -n "$stop_sha" && "$stop_sha" != "unknown" && "$entry_sha" == "$stop_sha" ]]; then
      break
    fi
    entry_epoch=""
    if [[ "$entry_gd" =~ \{([0-9]+)\} ]]; then
      entry_epoch="${BASH_REMATCH[1]}"
    fi
    if [[ -n "$entry_epoch" && "$since_epoch" -gt 0 ]] && (( entry_epoch < since_epoch )); then
      break
    fi
    is_ff=0
    if [[ "$entry_subject" == *[Ff]ast-forward* ]]; then
      is_ff=1
    fi
    has_valid_note=0
    expected_tree="$(git rev-parse --verify "${entry_sha}^{tree}" 2>/dev/null || true)"
    note_body="$(git notes --ref=refs/notes/merge-gate show "$entry_sha" 2>/dev/null || true)"
    if [[ -n "$expected_tree" && -n "$note_body" ]]; then
      while IFS= read -r note_line; do
        if [[ "$note_line" =~ ^merge-gate:\ PASS\ ([a-f0-9]{16,64})\ ([a-f0-9]{40})$ ]] && [[ "${BASH_REMATCH[2]}" == "$expected_tree" ]]; then
          has_valid_note=1
          break
        fi
      done <<< "$note_body"
    fi
    if (( is_ff == 0 || has_valid_note == 0 )); then
      reason=""
      (( is_ff == 0 )) && reason="not-fast-forward"
      if (( has_valid_note == 0 )); then
        reason="${reason:+${reason},}missing-merge-gate-note"
      fi
      non_queue_count=$((non_queue_count + 1))
      non_queue_rows+="${entry_sha:0:8}|${entry_subject}|${reason}"$'\n'
    fi
  done < <(git reflog show --date=unix --format='%H|%gd|%gs' main 2>/dev/null || true)
fi

# Query latest GitHub Actions verify.yml status on main.
ci_state="unavailable"
ci_conclusion=""
ci_run_id=""
ci_head_sha=""
if [[ "${KOVO_PULSE_SKIP_CI_CHECK:-0}" != "1" ]] && { command -v "$GH_BIN" >/dev/null 2>&1 || [[ -x "$GH_BIN" ]]; }; then
  ci_raw="$("$GH_BIN" run list --workflow verify.yml --branch main --limit 1 --json conclusion,status,databaseId,headSha 2>/dev/null || true)"
  if [[ -n "$ci_raw" ]]; then
    ci_parsed="$(node -e '
      try {
        const runs = JSON.parse(process.argv[1]);
        if (Array.isArray(runs) && runs.length > 0) {
          const r = runs[0] || {};
          console.log(`${r.conclusion || ""}|${r.status || ""}|${r.databaseId || ""}|${r.headSha || ""}`);
        }
      } catch {}
    ' "$ci_raw" 2>/dev/null || true)"
    if [[ -n "$ci_parsed" ]]; then
      IFS='|' read -r ci_conclusion ci_status_raw ci_run_id ci_head_sha <<< "$ci_parsed"
      if [[ "$ci_conclusion" == "failure" ]]; then
        ci_state="red"
      elif [[ "$ci_conclusion" == "success" ]]; then
        ci_state="green"
      elif [[ -n "$ci_status_raw" ]]; then
        ci_state="$ci_status_raw"
      fi
    fi
  fi
fi

rows=""
active=0
mergeable=0
blocked=0
merge_now=""
stale_dirty=
while IFS= read -r wt; do
  [[ -z "$wt" ]] && continue
  [[ "$wt" == "$ROOT" ]] && continue
  branch="$(git -C "$wt" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
  [[ "$branch" == "HEAD" || -z "$branch" ]] && continue
  # Archived/abandoned streams and other orchestrators' worktrees are not actionable.
  case "$branch" in
    agents/engine-port|agents/hybrid|m7-realistic|swarm-*|proto/*) continue;;
  esac
  ahead="$(git rev-list --count "main..$branch" 2>/dev/null || echo 0)"
  dirty="clean"
  [[ -n "$(git -C "$wt" status --porcelain 2>/dev/null | head -1)" ]] && dirty="dirty"
  last="$(git -C "$wt" log -1 --format=%ct 2>/dev/null || echo 0)"
  age=$(( now_epoch - last ))
  # Active = unmerged commits or uncommitted work. Merged clean branches are noise here.
  if [[ "$ahead" == "0" && "$dirty" == "clean" ]]; then continue; fi
  active=$((active+1))
  if [[ "$ahead" != "0" && "$dirty" == "clean" ]]; then
    mergeable=$((mergeable+1))
    if (( age >= 900 )); then merge_now+="  $branch (committed $((age/60))m ago, clean, +$ahead)"$'\n'; fi
  fi
  if [[ "$dirty" == "dirty" ]]; then
    blocked=$((blocked+1))
    if (( age >= 1800 )); then stale_dirty+="  $branch (dirty, last commit $((age/60))m ago)"$'\n'; fi
  fi
  rows+="$branch|$ahead|$dirty|$((age/60))m|$wt"$'\n'
done < <(git worktree list --porcelain | awk '/^worktree / {print $2}')

# R3-10: Repeat-patch escalation tripwire, deletion-debt audit, and net src/server LOC per landed stream.
r310_json="$(node -e '
  const { execFileSync } = require("node:child_process");
  const { existsSync, readFileSync } = require("node:fs");
  const { join, basename, resolve } = require("node:path");

  const root = process.argv[1];
  const nowEpoch = Number(process.argv[2]) || Math.floor(Date.now() / 1000);
  const rowsRaw = process.argv[3] || "";
  const windowSize = Math.max(1, Number(process.env.KOVO_PULSE_REPEAT_WINDOW || 30) || 30);
  const threshold = Math.max(2, Number(process.env.KOVO_PULSE_REPEAT_THRESHOLD || 2) || 2);
  const historyLimit = Math.max(windowSize, Number(process.env.KOVO_PULSE_HISTORY_LIMIT || 200) || 200);
  const netLocWindow = Math.max(1, Number(process.env.KOVO_PULSE_NET_LOC_WINDOW || 8) || 8);
  const backlogRel = process.env.KOVO_PULSE_BACKLOG_PATH || "plans/STREAM-BACKLOG.md";

  const git = (args, cwd = root) => {
    try {
      return execFileSync("git", ["-C", cwd, ...args], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch {
      return "";
    }
  };

  // Shallow clones (CI actions/checkout depth=1) graft their oldest commits as parentless roots, so
  // git log --name-only/--numstat reports the WHOLE TREE as the diff of that commit. Attributing that
  // snapshot to a fix commit escalates every source file and inflates net LOC; skip those commits.
  const shallowBoundary = new Set();
  const shallowPath = git(["rev-parse", "--git-path", "shallow"]).trim();
  if (shallowPath) {
    const abs = resolve(root, shallowPath);
    if (existsSync(abs)) {
      for (const line of readFileSync(abs, "utf8").split(/\r?\n/)) {
        const sha = line.trim();
        if (sha) shallowBoundary.add(sha);
      }
    }
  }
  const skippedBoundary = new Set();
  const isShallowBoundary = (sha) => {
    if (!shallowBoundary.has(sha)) return false;
    skippedBoundary.add(sha.slice(0, 7));
    return true;
  };

  let baseRef = "";
  if (git(["rev-parse", "--verify", "refs/heads/main"]).trim()) {
    baseRef = "main";
  } else if (git(["rev-parse", "--verify", "HEAD"]).trim()) {
    baseRef = "HEAD";
  }

  const isTrackedSourceFile = (filePath) => {
    const f = filePath.trim().replace(/\\/g, "/");
    if (!f) return false;
    if (f.startsWith("tests/") || f.startsWith("plans/") || f.startsWith("docs/") || f.startsWith(".github/")) return false;
    if (/\.(?:md|json|lock|txt|png|svg)$/i.test(f)) return false;
    return /^(?:src|scripts)\/.*\.(?:ts|tsx|js|mjs|cjs|sh|css)$/i.test(f);
  };

  const FIXES_LINE_RE = /^\s*Fixes:\s*(.+)$/gim;
  const FIX_ID_TOKEN_RE = /^(?:R[1-4]-[CHML]-\d+[a-z]?|R[2-3]-\d+[a-z]?|CQ-\d+[a-z]?|[CHML]-\d+[a-z]?|DD-\d+|#[0-9]+)$/i;
  const extractFixesIds = (body) => {
    const out = [];
    const seen = new Set();
    FIXES_LINE_RE.lastIndex = 0;
    for (const m of body.matchAll(FIXES_LINE_RE)) {
      const val = (m[1] || "").trim();
      if (!val) continue;
      for (const clause of val.split(",")) {
        const tokens = clause.trim().split(/\s+/).filter(Boolean);
        for (let i = 0; i < tokens.length; i += 1) {
          const cleaned = tokens[i].replace(/^[`([{"\x27]+|[`)\]}"\x27.,;:]+$/g, "");
          if (!cleaned || !/[A-Za-z0-9]/.test(cleaned) || /^(?:none|n\/a|null|todo|tbd)$/i.test(cleaned)) continue;
          if (i === 0 || FIX_ID_TOKEN_RE.test(cleaned)) {
            const key = cleaned.toUpperCase();
            if (!seen.has(key)) {
              seen.add(key);
              out.push(cleaned);
            }
          }
        }
      }
    }
    return out;
  };

  const parseLogBlocks = (raw) => {
    if (!raw) return [];
    const out = [];
    for (const chunk of raw.split("__COMMIT__\x1f")) {
      if (!chunk.trim()) continue;
      const endMeta = chunk.indexOf("\x1e");
      if (endMeta < 0) continue;
      const meta = chunk.slice(0, endMeta).split("\x1f");
      const files = chunk
        .slice(endMeta + 1)
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      out.push({
        sha: meta[0] || "",
        shortSha: meta[1] || "",
        subject: meta[2] || "",
        body: meta[3] || "",
        files,
      });
    }
    return out;
  };

  const recentFixByFile = new Map();
  const crossRoundFixesByFile = new Map();
  const activeStreamsByFile = new Map();

  if (baseRef) {
    const recentRaw = git([
      "log",
      "-n",
      String(windowSize),
      "--no-merges",
      "--format=__COMMIT__%x1f%H%x1f%h%x1f%s%x1f%B%x1e",
      "--name-only",
      baseRef,
    ]);
    for (const c of parseLogBlocks(recentRaw)) {
      if (isShallowBoundary(c.sha)) continue;
      const fixesIds = extractFixesIds(c.body);
      const isFix =
        fixesIds.length > 0 ||
        /^fix(?:\([^)]*\))?[!:]|\b(?:hotfix|regression)\b/i.test(c.subject);
      if (!isFix) continue;
      const uniqueFiles = new Set(c.files.filter(isTrackedSourceFile));
      for (const f of uniqueFiles) {
        let rec = recentFixByFile.get(f);
        if (!rec) {
          rec = { count: 0, commits: [], fixesIds: new Set() };
          recentFixByFile.set(f, rec);
        }
        rec.count += 1;
        rec.commits.push({ sha: c.shortSha, subject: c.subject });
        for (const id of fixesIds) rec.fixesIds.add(id);
      }
    }

    const histRaw = git([
      "log",
      "-n",
      String(historyLimit),
      "--no-merges",
      "--grep=^[[:space:]]*Fixes:",
      "--format=__COMMIT__%x1f%H%x1f%h%x1f%s%x1f%B%x1e",
      "--name-only",
      baseRef,
    ]);
    for (const c of parseLogBlocks(histRaw)) {
      if (isShallowBoundary(c.sha)) continue;
      const fixesIds = extractFixesIds(c.body);
      if (fixesIds.length === 0) continue;
      const uniqueFiles = new Set(c.files.filter(isTrackedSourceFile));
      for (const f of uniqueFiles) {
        let rec = crossRoundFixesByFile.get(f);
        if (!rec) {
          rec = { count: 0, commits: [], fixesIds: new Set() };
          crossRoundFixesByFile.set(f, rec);
        }
        rec.count += 1;
        rec.commits.push({ sha: c.shortSha, subject: c.subject });
        for (const id of fixesIds) rec.fixesIds.add(id);
      }
    }

    for (const line of rowsRaw.trim().split("\n").filter(Boolean)) {
      const parts = line.split("|");
      const branch = parts[0] || "";
      const wt = parts[4] || "";
      if (!branch || !wt) continue;
      const diffFiles = git(["diff", "--name-only", `${baseRef}...HEAD`], wt)
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(isTrackedSourceFile);
      for (const f of new Set(diffFiles)) {
        let set = activeStreamsByFile.get(f);
        if (!set) {
          set = new Set();
          activeStreamsByFile.set(f, set);
        }
        set.add(branch);
      }
    }
  }

  const candidateFiles = new Set([
    ...recentFixByFile.keys(),
    ...crossRoundFixesByFile.keys(),
    ...activeStreamsByFile.keys(),
  ]);
  const repeatPatchEscalations = [];
  for (const file of candidateFiles) {
    const recent = recentFixByFile.get(file);
    const hist = crossRoundFixesByFile.get(file);
    const streams = activeStreamsByFile.get(file);
    const recentCount = recent ? recent.count : 0;
    const histIdCount = hist ? hist.fixesIds.size : 0;
    const histCommitCount = hist ? hist.count : 0;
    const streamList = streams ? [...streams].sort() : [];
    const reasons = [];
    if (recentCount >= threshold) {
      reasons.push(`${recentCount} fix commits in last ${windowSize}`);
    }
    if (histIdCount >= threshold) {
      reasons.push(`cross-round Fixes history (${histIdCount} IDs across ${histCommitCount} commits)`);
    }
    if (streamList.length >= threshold) {
      reasons.push(`${streamList.length} active streams touching file`);
    }
    if (reasons.length === 0) continue;
    const allFixes = new Set([
      ...(recent ? recent.fixesIds : []),
      ...(hist ? hist.fixesIds : []),
    ]);
    const commitMap = new Map();
    for (const item of [...(recent ? recent.commits : []), ...(hist ? hist.commits : [])]) {
      if (!commitMap.has(item.sha)) commitMap.set(item.sha, item.subject);
    }
    repeatPatchEscalations.push({
      file,
      subsystem: basename(file).replace(/\.[^.]+$/, ""),
      recentFixCount: recentCount,
      historyFixCommitCount: histCommitCount,
      fixesIds: [...allFixes].sort(),
      crossRound: histIdCount >= threshold,
      activeStreams: streamList,
      commits: [...commitMap.keys()].slice(0, 6),
      reasons,
    });
  }
  repeatPatchEscalations.sort(
    (a, b) =>
      b.recentFixCount - a.recentFixCount ||
      b.historyFixCommitCount - a.historyFixCommitCount ||
      a.file.localeCompare(b.file),
  );

  // Parse ## Deletion Debt table from plans/STREAM-BACKLOG.md
  const deletionDebtEntries = [];
  const backlogAbs = join(root, backlogRel);
  if (existsSync(backlogAbs)) {
    const md = readFileSync(backlogAbs, "utf8");
    const secMatch = /(?:^|\n)##\s+Deletion Debt\b[^\n]*\n([\s\S]*?)(?=\n##\s+|$)/i.exec(md);
    if (secMatch) {
      const stripTicks = (s) => {
        const t = s.trim();
        return /^`[^`]+`$/.test(t) ? t.slice(1, -1).trim() : t;
      };
      for (const rawLine of secMatch[1].split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line.startsWith("|") || !line.endsWith("|")) continue;
        const cells = line
          .slice(1, -1)
          .split("|")
          .map((c) => c.trim());
        if (cells.length < 6) continue;
        if (/^id$/i.test(cells[0]) || cells.every((c) => /^:?-+:?$/.test(c))) continue;
        const id = stripTicks(cells[0]);
        const legacyPath = stripTicks(cells[1]);
        const replacement = stripTicks(cells[2]);
        const owner = stripTicks(cells[3]);
        const target = stripTicks(cells[4]);
        const status = stripTicks(cells[5]).toLowerCase();
        if (!id) continue;
        const dateMatch = /\b(\d{4}-\d{2}-\d{2})\b/.exec(target);
        const expiryDate = dateMatch ? dateMatch[1] : null;
        const retired = /^(?:retired|done|deleted|closed)$/.test(status);
        const overdue =
          !retired &&
          expiryDate !== null &&
          Date.parse(`${expiryDate}T23:59:59Z`) < nowEpoch * 1000;
        deletionDebtEntries.push({
          id,
          legacyPath,
          replacement,
          owner,
          target,
          expiryDate,
          status,
          retired,
          overdue,
        });
      }
    }
  }
  const deletionDebt = {
    path: backlogRel,
    open: deletionDebtEntries.filter((e) => !e.retired).length,
    overdue: deletionDebtEntries.filter((e) => e.overdue).length,
    retired: deletionDebtEntries.filter((e) => e.retired).length,
    entries: deletionDebtEntries,
  };

  // Net src/server LOC per recent landed stream (first-parent commits on baseRef)
  const netStreams = [];
  let totalAdded = 0;
  let totalDeleted = 0;
  if (baseRef) {
    const numstatRaw = git([
      "log",
      "--first-parent",
      "-n",
      String(netLocWindow),
      "--numstat",
      "--format=__COMMIT__%x1f%H%x1f%h%x1f%s",
      baseRef,
      "--",
      "src/server",
    ]);
    for (const chunk of numstatRaw.split("__COMMIT__\x1f")) {
      if (!chunk.trim()) continue;
      const lines = chunk.split(/\r?\n/);
      const header = (lines[0] || "").split("\x1f");
      if (isShallowBoundary(header[0] || "")) continue;
      const shortSha = header[1] || "";
      const subject = header[2] || "";
      let added = 0;
      let deleted = 0;
      for (const statLine of lines.slice(1)) {
        const m = /^(\d+)\t(\d+)\t(.+)$/.exec(statLine.trim());
        if (!m) continue;
        added += Number(m[1]);
        deleted += Number(m[2]);
      }
      totalAdded += added;
      totalDeleted += deleted;
      netStreams.push({
        sha: shortSha,
        subject,
        added,
        deleted,
        net: added - deleted,
      });
    }
  }
  const netServerLoc = {
    baseRef: baseRef || null,
    window: netLocWindow,
    totalAdded,
    totalDeleted,
    totalNet: totalAdded - totalDeleted,
    streams: netStreams,
  };

  console.log(
    JSON.stringify({
      repeatPatchWindow: windowSize,
      repeatPatchThreshold: threshold,
      repeatPatchEscalations,
      deletionDebt,
      netServerLoc,
      shallowHistory: {
        shallow: shallowBoundary.size > 0,
        skippedBoundaryCommits: [...skippedBoundary].sort(),
      },
    }),
  );
' "$ROOT" "$now_epoch" "$rows" 2>/dev/null || echo '{}')"

# Autonomous lease (room-manager SKILL §6 "Autonomous Lease & Non-Parking Invariant"):
# an active timed/goal-boxed lease with 0 live workers/jobs is an idle-parking violation.
LEASE_STATE_DIR="${KOVO_STATE_DIR:-${KOVO_GATE_STATE_DIR:-${HOME}/.config/kovo}}"
lease_proc_jobs=0
if [[ "${KOVO_PULSE_SKIP_PROC_SCAN:-0}" != "1" ]]; then
  lease_proc_jobs="$(ps -eo args 2>/dev/null | grep -E 'dispatch-worker\.mjs|run-batch\.mjs|kovo-redblue|kernel-redblue-loop|kovo-bench|benchmark-(realistic|recall|reason)|floor-repeat|oss-dogfood-vm' | grep -vc grep || true)"
  case "$lease_proc_jobs" in ''|*[!0-9]*) lease_proc_jobs=0;; esac
fi
lease_json="$(node -e '
  const { existsSync, readFileSync, readdirSync, statSync } = require("node:fs");
  const { join } = require("node:path");
  const [dir, nowEpochArg, procJobsArg] = process.argv.slice(1);
  const nowMs = (Number(nowEpochArg) || Math.floor(Date.now() / 1000)) * 1000;
  const out = { state: "none", reason: null, goal: null, untilIso: null, remainingMinutes: null, queued: 0, nextItem: null,
    activeWorkers: 0, activeJobMarkers: 0, activeProcJobs: Number(procJobsArg) || 0, idleViolation: false };
  const leasePath = join(dir, "autonomous-lease.json");
  if (!existsSync(leasePath)) { console.log(JSON.stringify(out)); process.exit(0); }
  let lease;
  try { lease = JSON.parse(readFileSync(leasePath, "utf8")); } catch (e) { lease = null; }
  const untilMs = lease && typeof lease.untilIso === "string" ? Date.parse(lease.untilIso) : NaN;
  if (!lease || typeof lease !== "object" || Array.isArray(lease) || !Number.isFinite(untilMs)) {
    out.state = "invalid";
    out.reason = !lease || typeof lease !== "object" || Array.isArray(lease) ? "unparseable JSON object" : "missing/invalid untilIso";
    console.log(JSON.stringify(out)); process.exit(0);
  }
  const queue = Array.isArray(lease.nextQueue) ? lease.nextQueue.filter((q) => typeof q === "string" && q.trim()) : [];
  Object.assign(out, { goal: typeof lease.goal === "string" ? lease.goal : null, untilIso: lease.untilIso, queued: queue.length, nextItem: queue[0] ?? null });
  const cap = Number(lease.spendCapUsd), spent = Number(lease.spentUsd);
  if (lease.goalMet === true) { out.reason = "goal met"; }
  else if (nowMs >= untilMs) { out.reason = "expired"; }
  else if (Number.isFinite(cap) && Number.isFinite(spent) && spent >= cap) { out.reason = "budget exhausted"; }
  else if (typeof lease.blocker === "string" && lease.blocker.trim()) { out.state = "blocked"; out.reason = "external blocker"; }
  else { out.state = "active"; }
  if (out.state === "none") { console.log(JSON.stringify(out)); process.exit(0); }
  out.remainingMinutes = Math.max(0, Math.floor((untilMs - nowMs) / 60000));
  const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e && e.code === "EPERM"; } };
  try {
    const reg = JSON.parse(readFileSync(join(dir, "worker-registry.json"), "utf8"));
    for (const w of Object.values((reg && reg.workers) || {})) {
      if (w && w.status === "running" && Number.isInteger(w.pid) && w.pid > 0 && alive(w.pid)) out.activeWorkers++;
    }
  } catch {}
  // Remote/benchmark job markers: any file under active-jobs/ touched within the last 2h.
  try {
    for (const name of readdirSync(join(dir, "active-jobs"))) {
      const st = statSync(join(dir, "active-jobs", name));
      if (st.isFile() && nowMs - st.mtimeMs < 2 * 3600 * 1000) out.activeJobMarkers++;
    }
  } catch {}
  out.idleViolation = out.state === "active" && out.activeWorkers + out.activeJobMarkers + out.activeProcJobs === 0;
  console.log(JSON.stringify(out));
' "$LEASE_STATE_DIR" "$now_epoch" "$lease_proc_jobs" 2>/dev/null || echo '{"state":"invalid","reason":"lease check failed"}')"

# priorities.md follow-through (room-manager SKILL §6 Proactive Reflex #7): every `## Plan ...`
# checklist that has started (>=1 `[x]`, or a follow-up wave unblocked) but whose exit gate is not
# `[x]` is still owed. Prints only plan titles, counts, and the next item label (never the raw file).
followthrough_json="$(node -e '
  const { existsSync, readFileSync } = require("node:fs");
  const path = require("node:path").join(process.argv[1], "priorities.md");
  const out = { path: "priorities.md", present: false, plans: [], due: [] };
  if (!existsSync(path)) { console.log(JSON.stringify(out)); process.exit(0); }
  out.present = true;
  const clean = (s) => {
    let t = String(s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
    t = t.replace(/\b(?:sk|ghp|gho|ghs|github_pat|xox[abp])[-_][A-Za-z0-9_-]{8,}/g, "<redacted>");
    t = t.replace(/[A-Za-z0-9+/_=-]{32,}/g, (m) => (/[0-9]/.test(m) && /[A-Za-z]/.test(m) ? "<redacted>" : m));
    return t.length > 160 ? `${t.slice(0, 157)}...` : t;
  };
  const lines = readFileSync(path, "utf8").split(/\r?\n/);
  const sections = [];
  let cur = null, fence = false;
  for (const line of lines) {
    if (/^\s*(```|~~~)/.test(line)) { fence = !fence; continue; }
    if (fence) continue;
    const h = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (h && h[1].length <= 2) {
      cur = /^plan\b/i.test(h[2]) ? { title: clean(h[2]), closed: false, items: [] } : null;
      if (cur) sections.push(cur);
      continue;
    }
    if (!cur) continue;
    if (/^\s*status\s*:\s*\**\s*(done|closed|complete|completed|superseded|abandoned|cancell?ed)\b/i.test(line)) cur.closed = true;
    const m = /^(\s*)[-*+]\s+\[([ xX])\]\s+(.*)$/.exec(line);
    if (m) cur.items.push({ indent: m[1].replace(/\t/g, "  ").length, checked: m[2] !== " ", text: m[3].trim() });
  }
  // Checked items anywhere may carry `UNBLOCKS <label>` hints for waves in any plan.
  const unblockHints = sections.flatMap((s) => s.items.filter((i) => i.checked).map((i) => /UNBLOCKS\b(.*)$/i.exec(i.text)?.[1] || "")).filter(Boolean);
  const labelOf = (text) => {
    const t = text.replace(/[`*_]/g, "");
    const w = /^((?:wave|phase|stage|step)\s*[\w.-]+|exit\s+gate(?:\s+[\w.-]+)?)/i.exec(t);
    return w ? w[1] : (t.split(/\s+/)[0] || "");
  };
  const mentions = (hint, label) => {
    const esc = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return label.length > 0 && new RegExp(`(^|[^\\w.])${esc}(?![\\w])`, "i").test(hint);
  };
  for (const s of sections) {
    if (s.items.length === 0) continue;
    const top = Math.min(...s.items.map((i) => i.indent));
    const stages = [];
    for (const it of s.items) {
      if (it.indent <= top || stages.length === 0) stages.push({ head: it, children: [] });
      else stages[stages.length - 1].children.push(it);
    }
    for (const st of stages) {
      st.label = clean(labelOf(st.head.text));
      st.leaves = st.children.length > 0 ? st.children : [st.head];
      st.complete = st.head.checked || st.leaves.every((l) => l.checked);
      st.started = st.leaves.some((l) => l.checked);
      st.exitGate = /^exit\s+gate\b/i.test(st.head.text.replace(/[`*_]/g, ""));
    }
    const leaves = stages.flatMap((st) => (st.head.checked ? st.leaves.map((l) => ({ ...l, checked: true })) : st.leaves));
    const total = leaves.length;
    const done = leaves.filter((l) => l.checked).length;
    const exitChecked = stages.some((st) => st.exitGate && st.head.checked);
    const ready = [];
    let next = null;
    stages.forEach((st, idx) => {
      if (st.complete) return;
      const priorDone = stages.slice(0, idx).every((p) => p.complete);
      const hinted = unblockHints.some((h) => mentions(h, st.label));
      if (!priorDone && !hinted) return;
      if (!next) next = st.leaves.find((l) => !l.checked) || st.head;
      const isWave = st.children.length > 0 || /^(wave|phase|stage|step)\b/i.test(st.label);
      if (idx > 0 && isWave && !st.started && !st.exitGate) ready.push({ wave: st.label, reason: priorDone ? "prior waves complete" : "UNBLOCKS met" });
    });
    const complete = s.closed || exitChecked || done === total;
    const due = !complete && next !== null && (done > 0 || ready.length > 0);
    const plan = { title: s.title, done, total, complete, due, next: next ? clean(next.text) : null, readyWaves: ready };
    out.plans.push(plan);
    if (due) out.due.push(plan);
  }
  console.log(JSON.stringify(out));
' "$LEASE_STATE_DIR" 2>/dev/null || echo '{"path":"priorities.md","present":true,"error":"follow-through check failed","plans":[],"due":[]}')"

# The R3-10 payload grows with repo history (escalations, LOC streams) and can exceed the kernel's
# 128 KiB per-argument cap (E2BIG), so it is always piped through stdin, never passed in argv.
if (( json )); then
  printf '%s' "$r310_json" | node -e '
    const rows=process.argv[1].trim();
    const nq=process.argv[4].trim();
    const extra=JSON.parse(require("node:fs").readFileSync(0,"utf8")||"{}");
    let lease={state:"invalid"}; try { lease=JSON.parse(process.argv[9]||"{}"); } catch {}
    let followThrough={present:false,plans:[],due:[]}; try { followThrough=JSON.parse(process.argv[10]||"{}"); } catch {}
    const parse=s=>s? s.split("\n").map(l=>{const p=l.split("|");return {branch:p[0],commitsAhead:Number(p[1]),state:p[2],lastCommitAge:p[3],worktree:p[4]}}):[];
    const parseNq=s=>s? s.split("\n").map(l=>{const p=l.split("|");return {sha:p[0],subject:p[1],reason:p[2]}}):[];
    console.log(JSON.stringify({
      when:process.argv[2],
      main:process.argv[3],
      active:parse(rows),
      nonQueueMerges:parseNq(nq),
      ci:{state:process.argv[5],conclusion:process.argv[6]||null,runId:process.argv[7]||null,headSha:process.argv[8]||null},
      repeatPatchWindow:extra.repeatPatchWindow??30,
      repeatPatchThreshold:extra.repeatPatchThreshold??2,
      repeatPatchEscalations:extra.repeatPatchEscalations??[],
      deletionDebt:extra.deletionDebt??{path:"plans/STREAM-BACKLOG.md",open:0,overdue:0,retired:0,entries:[]},
      netServerLoc:extra.netServerLoc??{baseRef:null,window:8,totalAdded:0,totalDeleted:0,totalNet:0,streams:[]},
      shallowHistory:extra.shallowHistory??{shallow:false,skippedBoundaryCommits:[]},
      autonomousLease:lease,
      followThrough
    },null,1));
  ' "$rows" "$now" "$main_rev" "$non_queue_rows" "$ci_state" "$ci_conclusion" "$ci_run_id" "$ci_head_sha" "$lease_json" "$followthrough_json"
  json_status=$?
  if (( json_status != 0 )); then
    printf 'parallel-pulse: --json emitter failed (exit %s); refusing to report success with empty output\n' "$json_status" >&2
  fi
  exit "$json_status"
fi

printf 'parallel pulse %s  (main %s)\n' "$now" "$main_rev"
if [[ "$ci_state" == "red" ]]; then
  printf 'CI RED: latest verify.yml run #%s on main concluded failure (sha %s)\n' "${ci_run_id:-unknown}" "${ci_head_sha:0:8}"
elif [[ "$ci_state" == "green" ]]; then
  printf 'CI status: GREEN (verify.yml run #%s)\n' "${ci_run_id:-unknown}"
elif [[ "$ci_state" != "unavailable" ]]; then
  printf 'CI status: %s (verify.yml run #%s)\n' "$ci_state" "${ci_run_id:-unknown}"
else
  printf 'CI status: unavailable (gh check skipped)\n'
fi
# Ground truth & real-CVE scoreboard from an external, git-ignored ledger (never in the repo/AGENTS.md).
# Missing ledger: silent skip. Malformed ledger: one warning line, never fails the pulse.
# Shape: { "updatedAt": "...", "apps": [ { "app", "ref", "cve"?, "kovoConfirmed", "verifiedTotal",
# "kovoFp", "kind"? } ] } (also accepts "entries", a top-level array, or an object keyed by app name).
ground_truth_ledger="${KOVO_GROUND_TRUTH_LEDGER:-${HOME}/.config/kovo/ground-truth-ledger.json}"
if [[ -f "$ground_truth_ledger" ]]; then
  node -e '
    const { readFileSync } = require("node:fs");
    let j;
    try {
      j = JSON.parse(readFileSync(process.argv[1], "utf8"));
    } catch {
      console.log("WARN ground_truth: ledger is not valid JSON — skipped (fix KOVO_GROUND_TRUTH_LEDGER)");
      process.exit(0);
    }
    const s = (v, max = 48) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);
    const n = (v) => (Number.isFinite(Number(v)) && v !== null && v !== "" ? Math.trunc(Number(v)) : 0);
    let rows = Array.isArray(j) ? j : Array.isArray(j?.apps) ? j.apps : Array.isArray(j?.entries) ? j.entries : null;
    if (!rows && j && typeof j === "object") {
      const src = j.apps && typeof j.apps === "object" ? j.apps : j;
      rows = Object.entries(src)
        .filter(([k, v]) => k !== "updatedAt" && v && typeof v === "object" && !Array.isArray(v))
        .map(([k, v]) => ({ app: k, ...v }));
    }
    rows = (rows || []).filter((r) => r && typeof r === "object");
    const updated = s(Array.isArray(j) ? "" : j?.updatedAt) || "unknown";
    console.log(`ground_truth (updated ${updated}):`);
    let conf = 0, total = 0, fp = 0;
    for (const r of rows) {
      const c = n(r.kovoConfirmed), t = n(r.verifiedTotal), f = n(r.kovoFp);
      conf += c; total += t; fp += f;
      const label = [s(r.ref), s(r.cve)].filter(Boolean).join(", ");
      const kind = s(r.kind);
      console.log(`  ${s(r.app || r.name) || "?"}${label ? ` (${label})` : ""}: kovo=${c}/${t} fp=${f}${kind ? ` [${kind}]` : ""}`);
    }
    if (rows.length === 0) console.log("  (no entries)");
    console.log(`real-vuln confirmed: ${conf}/${total} (fp=${fp})`);
  ' "$ground_truth_ledger" 2>/dev/null || printf 'WARN ground_truth: ledger read failed — skipped\n'
fi
if (( non_queue_count > 0 )); then
  printf '%s' "$non_queue_rows" | while IFS='|' read -r sha subj reason; do
    [[ -z "$sha" ]] && continue
    printf 'ACTION NON-QUEUE MERGE: %s (%s) — %s\n' "$sha" "$subj" "$reason"
  done
fi
if [[ -z "$rows" ]]; then
  printf 'active streams: none\n'
else
  printf 'active streams (%d):\n' "$active"
  printf '%s' "$rows" | while IFS='|' read -r b a s age w; do
    printf '  %-30s +%-3s %-6s last commit %-5s %s\n' "$b" "$a" "$s" "$age" "$w"
  done
fi
printf 'mergeable (ahead, clean): %d    dirty/in-progress: %d\n' "$mergeable" "$blocked"
if [[ -n "$merge_now" ]]; then
  printf 'ACTION MERGE NOW (clean + ahead >=15m):\n%s' "$merge_now"
fi
if [[ -n "$stale_dirty" ]]; then
  printf 'ACTION CHECKPOINT/SPLIT (dirty >=30m):\n%s' "$stale_dirty"
fi
ready_count="$(grep -c 'status: ready' plans/STREAM-BACKLOG.md 2>/dev/null || true)"
ready_count="${ready_count:-0}"
if (( active < 3 && ready_count > 0 )); then
  printf 'ACTION UNDER-PARALLELIZED: %d active stream(s), %d ready backlog task(s) — dispatch disjoint work now\n' "$active" "$ready_count"
fi

node -e '
  let l = {};
  try { l = JSON.parse(process.argv[1] || "{}"); } catch {}
  if (l.state === "active" || l.state === "blocked") {
    const tag = l.state === "active" ? "ACTIVE" : "BLOCKED";
    const jobs = (l.activeWorkers || 0) + (l.activeJobMarkers || 0) + (l.activeProcJobs || 0);
    console.log(`autonomous_lease=${tag} (until=${l.untilIso}, remaining=${l.remainingMinutes}m, queued=${l.queued}, live_workers=${jobs})`);
    if (l.idleViolation) {
      console.log("ACTION LEASE_IDLE_VIOLATION: active autonomous lease has 0 active workers — dispatch next bottleneck from nextQueue immediately");
      console.log(l.nextItem ? `  next: ${l.nextItem}` : "  nextQueue empty — dispatch the top kovo-why reject");
    }
  } else if (l.state === "invalid") {
    console.log(`autonomous_lease=invalid (${l.reason || "unknown"}) — fix autonomous-lease.json`);
  } else {
    console.log(l.reason ? `autonomous_lease=none (${l.reason})` : "autonomous_lease=none");
  }
' "$lease_json"

node -e '
  let f = {};
  try { f = JSON.parse(process.argv[1] || "{}"); } catch {}
  if (!f.present) { console.log("follow_through: no priorities.md"); process.exit(0); }
  if (f.error) { console.log(`follow_through: ${f.error} — check priorities.md`); process.exit(0); }
  const plans = Array.isArray(f.plans) ? f.plans : [];
  const due = Array.isArray(f.due) ? f.due : [];
  console.log(`follow_through: ${plans.length} plan(s) tracked, ${due.length} due`);
  for (const p of due) {
    console.log(`FOLLOW_THROUGH_DUE: ${p.title} (${p.done}/${p.total} done; next: ${p.next})`);
    for (const w of p.readyWaves || []) console.log(`  auto-fire: ${w.wave} unblocked (${w.reason})`);
  }
' "$followthrough_json"

printf 'leases held by active streams:\n'
printf '%s' "$rows" | while IFS='|' read -r b a s age w; do
  [[ -z "$b" ]] && continue
  files="$(git -C "$w" diff --name-only main...HEAD 2>/dev/null | head -6 | tr '\n' ' ')"
  printf '  %-30s %s\n' "$b" "${files:-<no committed files yet>}"
done

stamp="${HOME}/.config/guardian/last-consult"
if [[ -f "$stamp" ]]; then
  last="$(cat "$stamp" 2>/dev/null || echo 0)"
  case "$last" in ''|*[!0-9]*) last=0;; esac
  age_h=$(( (now_epoch - last) / 3600 ))
  age_m=$(( ((now_epoch - last) % 3600) / 60 ))
  if (( now_epoch - last > 3600 )); then
    printf 'GEMINI CHECK-IN OVERDUE: last consult %sh%sm ago — run the hillclimb-consult skill now\n' "$age_h" "$age_m"
  else
    printf 'last Gemini check-in: %sh%sm ago\n' "$age_h" "$age_m"
  fi
else
  printf 'GEMINI CHECK-IN OVERDUE: no recorded consult — run the hillclimb-consult skill now\n'
fi

printf 'stale benchmark processes (>25 min; a 600 s cell should never run this long):\n'
stale="$(ps -eo pid,etimes,args 2>/dev/null | grep -E 'benchmark-(realistic|recall|reason)|floor-repeat' | grep -v grep | awk '$2>1500 {print "  pid " $1 " age " int($2/60) "m"}')"
if [[ -n "$stale" ]]; then printf '%s\n' "$stale"; else printf '  none\n'; fi

# Print R3-10 repeat-patch escalation tripwire, deletion debt, and net src/server LOC summary.
printf '%s' "$r310_json" | node -e '
  const data = JSON.parse(require("node:fs").readFileSync(0, "utf8") || "{}");
  const esc = Array.isArray(data.repeatPatchEscalations) ? data.repeatPatchEscalations : [];
  const win = data.repeatPatchWindow ?? 30;
  if (esc.length > 0) {
    for (const item of esc) {
      const fixesStr = item.fixesIds && item.fixesIds.length > 0 ? `; Fixes: ${item.fixesIds.join(", ")}` : "";
      const commitsStr = item.commits && item.commits.length > 0 ? `; commits: ${item.commits.join(", ")}` : "";
      console.log(
        `ESCALATE ARCHITECTURE MOVE: ${item.file} (${item.reasons.join("; ")}${commitsStr}${fixesStr}) — per AGENTS.md Systemic Fixes rule 6, pause and open a systemic refactor ticket + reviewer sign-off (advisory; never blocks urgent critical fixes)`,
      );
    }
  } else {
    console.log(`repeat-patch tripwire (last ${win} commits): ok (0 escalations)`);
  }

  const dd = data.deletionDebt || { path: "plans/STREAM-BACKLOG.md", open: 0, overdue: 0, retired: 0, entries: [] };
  console.log(`deletion debt (${dd.path}): ${dd.open} open, ${dd.overdue} overdue, ${dd.retired} retired`);
  for (const e of dd.entries || []) {
    if (e.overdue) {
      console.log(`ACTION DELETION DEBT OVERDUE: ${e.id} (${e.legacyPath}) owner=${e.owner} target=${e.target}`);
    }
  }
  const openNonOverdue = (dd.entries || []).filter((e) => !e.retired && !e.overdue);
  for (const e of openNonOverdue.slice(0, 6)) {
    console.log(`  ${e.id} [${e.status}] ${e.legacyPath} -> ${e.replacement} (owner: ${e.owner}, target: ${e.target})`);
  }

  const loc = data.netServerLoc || { baseRef: null, window: 8, totalAdded: 0, totalDeleted: 0, totalNet: 0, streams: [] };
  const fmtSigned = (n) => (n >= 0 ? `+${n}` : `${n}`);
  const touched = (loc.streams || []).filter((s) => s.added > 0 || s.deleted > 0);
  console.log(
    `net src/server LOC (last ${(loc.streams || []).length} landed commits${loc.baseRef ? ` on ${loc.baseRef}` : ""}): ${fmtSigned(loc.totalNet)} (+${loc.totalAdded}/-${loc.totalDeleted})`,
  );
  for (const s of touched.slice(0, 8)) {
    console.log(`  ${s.sha}  net ${fmtSigned(s.net)} (+${s.added}/-${s.deleted})  ${s.subject}`);
  }
  const sh = data.shallowHistory || { shallow: false, skippedBoundaryCommits: [] };
  if (sh.shallow) {
    const skipped = sh.skippedBoundaryCommits || [];
    console.log(
      `WARN shallow clone: ${skipped.length} grafted boundary commit(s) excluded from repeat-patch/LOC history` +
        (skipped.length > 0 ? ` (${skipped.join(", ")})` : "") +
        " — fetch full history for a complete audit",
    );
  }
'


cat <<'CHECK'
pulse questions:
  1. Any active stream clean and ahead? Merge it, run worker-gate, push.
  2. Any P0 item unstarted on a free lease? Launch that stream now.
  3. Is a P0 item blocked only by a file lease? Park the holder and reclaim the file.
  4. Are acceptance gates unmeasured (realism / anti-heuristic / agentic-vs-floor / chains)? Start the measurement.
  5. Nothing actionable? Say so and stop. Do not invent work — unless autonomous_lease=ACTIVE: then pop nextQueue (or the top kovo-why reject) and dispatch it.
  6. Any FOLLOW_THROUGH_DUE? Dispatch its next item / auto-fire wave now and tick priorities.md as each wave lands, until the exit gate is [x].
CHECK
