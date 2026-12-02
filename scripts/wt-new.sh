#!/usr/bin/env bash
# Seeded worktree bootstrap (VELOCITY: c).
#
# Usage:
#   bash scripts/wt-new.sh [--reuse] [--no-tsc-seed] <branch> <worktree-dir> [base-ref=main]
#   bash scripts/wt-new.sh --seed-only [<worktree-dir>=.]
#
# Creates (or, with --reuse, re-attaches) a git worktree and makes it gate-ready in one step:
#   1. `git worktree add -b <branch> <dir> <base-ref>` (existing branch requires --reuse, which then
#      runs `git worktree add <dir> <branch>`, or is a no-op when <dir> is already that branch's worktree).
#   2. Symlinks <main-repo>/node_modules and <main-repo>/worker/node_modules into the worktree and makes
#      sure both (and the `.kovo/` tsc cache) stay excluded via <git-common-dir>/info/exclude
#      (never `git add`-able, never untracked noise).
#   3. Seeds <dir>/.kovo/tsc.tsbuildinfo from the newest valid cached buildinfo
#      ($KOVO_TSC_CACHE_FILE, ${KOVO_TSC_CACHE_DIR:-~/.cache/kovo}/main.tsbuildinfo, <main-repo>/.kovo/tsc.tsbuildinfo),
#      rebasing node_modules `fileNames` exactly like `run_typecheck_incremental` in scripts/worker-gate.sh,
#      so the first `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo` is warm (~5s, not ~28s).
#   4. Prints a 1-line summary with the incremental tsc command.
#
# --seed-only re-runs steps 2–3 on an existing worktree (e.g. a worker missing .kovo/tsc.tsbuildinfo).
# Exit codes: 0 ok, 1 git/worktree failure, 2 usage error.
set -euo pipefail

TSC_CMD='npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo'

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'wt-new: %s\n' "$1" >&2; exit "${2:-1}"; }

reuse=0
seed_tsc=1
seed_only=0
positional=()
while (($#)); do
  case "$1" in
    --reuse) reuse=1 ;;
    --no-tsc-seed) seed_tsc=0 ;;
    --seed-only) seed_only=1 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; positional+=("$@"); break ;;
    -*) die "unknown option $1" 2 ;;
    *) positional+=("$1") ;;
  esac
  shift
done

# Resolve the main repository (owner of the shared .git dir) from wherever we are invoked.
common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || die "not inside a git repository"
main_repo="$(cd "$common_dir/.." && pwd -P)"

# Rebase + atomically install a tsbuildinfo seed. Mirrors scripts/worker-gate.sh run_typecheck_incremental.
seed_tsbuildinfo() {
  local wt="$1" local_file="$1/.kovo/tsc.tsbuildinfo" cand best="" best_mtime=0 mtime
  local candidates=()
  [[ -n "${KOVO_TSC_CACHE_FILE:-}" ]] && candidates+=("$KOVO_TSC_CACHE_FILE")
  candidates+=("${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}/main.tsbuildinfo" "$main_repo/.kovo/tsc.tsbuildinfo")
  for cand in "${candidates[@]}"; do
    [[ -f "$cand" ]] || continue
    [[ "$(cd "$(dirname "$cand")" && pwd -P)/$(basename "$cand")" == "$(cd "$wt" && pwd -P)/.kovo/tsc.tsbuildinfo" ]] && continue
    mtime="$(stat -c %Y "$cand" 2>/dev/null || stat -f %m "$cand")"
    if (( mtime > best_mtime )); then best="$cand"; best_mtime="$mtime"; fi
  done
  if [[ -z "$best" ]]; then echo "none"; return 0; fi
  if [[ -f "$local_file" && ! "$best" -nt "$local_file" ]]; then echo "kept-local"; return 0; fi
  mkdir -p "$wt/.kovo"
  if node - "$wt" "$best" "$local_file" <<'EOF' 2>/dev/null; then echo "$best"; else rm -f "$local_file"; echo "invalid-seed"; fi
const fs = require('node:fs');
const path = require('node:path');

const [rootDir, seedFile, localFile] = process.argv.slice(2);
const raw = fs.readFileSync(seedFile, 'utf8');
const data = JSON.parse(raw);
if (!data || typeof data !== 'object' || !Array.isArray(data.fileNames)) {
  process.exit(1);
}

const localDir = path.dirname(localFile);
const toPosix = (p) => p.split(path.sep).join('/');
const nmPath = path.join(rootDir, 'node_modules');
const wnmPath = path.join(rootDir, 'worker', 'node_modules');
const nmRel = fs.existsSync(nmPath) ? toPosix(path.relative(localDir, fs.realpathSync(nmPath))) : null;
const wnmRel = fs.existsSync(wnmPath) ? toPosix(path.relative(localDir, fs.realpathSync(wnmPath))) : null;

if (nmRel || wnmRel) {
  data.fileNames = data.fileNames.map((entry) => {
    if (typeof entry !== 'string') return entry;
    if (wnmRel) {
      const wm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)worker\/node_modules(\/.*)$/);
      if (wm) return `${wnmRel}${wm[1]}`;
    }
    if (nmRel) {
      const nm = entry.match(/^(?:\.\.\/)+.*?(?:^|\/)node_modules(\/.*)$/);
      if (nm) return `${nmRel}${nm[1]}`;
    }
    return entry;
  });
}

const tmpFile = `${localFile}.tmp.${process.pid}`;
fs.writeFileSync(tmpFile, JSON.stringify(data));
fs.renameSync(tmpFile, localFile);
EOF
}

# Ensure `/<rel>` is excluded via the shared info/exclude (idempotent).
ensure_excluded() {
  local rel="$1" exclude="$common_dir/info/exclude"
  mkdir -p "$common_dir/info"
  touch "$exclude"
  grep -qxF "/$rel" "$exclude" || printf '/%s\n' "$rel" >>"$exclude"
}

# Symlink <main-repo>/<rel> into the worktree. Prints linked|present|absent|conflict.
link_modules() {
  local wt="$1" rel="$2" src="$main_repo/$2" dst="$1/$2"
  ensure_excluded "$rel"
  if [[ ! -d "$src" ]]; then echo "absent"; return 0; fi
  if [[ -L "$dst" ]]; then
    [[ "$(readlink -f "$dst")" == "$(readlink -f "$src")" ]] && echo "linked" || echo "conflict"
    return 0
  fi
  if [[ -e "$dst" ]]; then echo "present"; return 0; fi
  [[ -d "$(dirname "$dst")" ]] || { echo "absent"; return 0; }
  ln -s "$src" "$dst"
  echo "linked"
}

prepare_worktree() {
  local wt="$1" nm wnm seed="skipped"
  nm="$(link_modules "$wt" node_modules)"
  wnm="$(link_modules "$wt" worker/node_modules)"
  [[ "$nm" == conflict ]] && printf 'wt-new: warning: %s/node_modules is a symlink to a different tree; left untouched\n' "$wt" >&2
  [[ "$wnm" == conflict ]] && printf 'wt-new: warning: %s/worker/node_modules is a symlink to a different tree; left untouched\n' "$wt" >&2
  if (( seed_tsc == 1 )); then
    ensure_excluded ".kovo/" # local tsc cache; already in Kovo's .gitignore, enforced here for any checkout
    seed="$(seed_tsbuildinfo "$wt")"
  fi
  PREP_SUMMARY="node_modules=$nm worker/node_modules=$wnm tsc-seed=$seed"
}

if (( seed_only == 1 )); then
  (( ${#positional[@]} <= 1 )) || die "--seed-only takes at most one <worktree-dir>" 2
  wt_dir="${positional[0]:-.}"
  [[ -d "$wt_dir" ]] || die "worktree dir '$wt_dir' does not exist" 2
  wt_abs="$(cd "$wt_dir" && pwd -P)"
  prepare_worktree "$wt_abs"
  printf 'wt-new: seeded %s (%s) -> cd %s && %s\n' "$wt_abs" "$PREP_SUMMARY" "$wt_abs" "$TSC_CMD"
  exit 0
fi

(( ${#positional[@]} >= 2 && ${#positional[@]} <= 3 )) || { usage >&2; exit 2; }
branch="${positional[0]}"
wt_dir="${positional[1]}"
base_ref="${positional[2]:-main}"

git check-ref-format --branch "$branch" >/dev/null 2>&1 || die "invalid branch name '$branch'" 2

branch_exists=0
git show-ref --verify --quiet "refs/heads/$branch" && branch_exists=1

# Is <wt_dir> already a registered worktree (and on which branch)?
existing_wt_branch=""
if [[ -d "$wt_dir" ]]; then
  wt_probe="$(cd "$wt_dir" && pwd -P)"
  existing_wt_branch="$(git worktree list --porcelain | awk -v d="$wt_probe" '
    $1 == "worktree" { cur = substr($0, 10) }
    $1 == "branch" && cur == d { b = substr($0, 8); sub("^refs/heads/", "", b); print b }')"
fi

action=""
if [[ -n "$existing_wt_branch" ]]; then
  [[ "$existing_wt_branch" == "$branch" ]] || die "'$wt_dir' is already a worktree for branch '$existing_wt_branch'"
  (( reuse == 1 )) || die "'$wt_dir' already exists as the worktree for '$branch' (pass --reuse to re-seed it)"
  action="reused"
elif [[ -e "$wt_dir" ]] && [[ -n "$(ls -A "$wt_dir" 2>/dev/null)" ]]; then
  die "'$wt_dir' exists and is not an empty directory"
elif (( branch_exists == 1 )); then
  (( reuse == 1 )) || die "branch '$branch' already exists (pass --reuse to attach a worktree to it)"
  git worktree add --quiet "$(realpath -m "$wt_dir")" "$branch" >&2 || die "git worktree add failed"
  action="attached"
else
  git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null || die "base ref '$base_ref' does not resolve to a commit" 2
  git worktree add --quiet -b "$branch" "$(realpath -m "$wt_dir")" "$base_ref" >&2 || die "git worktree add failed"
  action="created"
fi

wt_abs="$(cd "$wt_dir" && pwd -P)"
prepare_worktree "$wt_abs"
head_sha="$(git -C "$wt_abs" rev-parse --short HEAD)"
printf 'wt-new: %s %s @ %s (base %s, HEAD %s; %s) -> cd %s && %s\n' \
  "$action" "$branch" "$wt_abs" "$base_ref" "$head_sha" "$PREP_SUMMARY" "$wt_abs" "$TSC_CMD"
