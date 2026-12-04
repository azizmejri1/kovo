---
name: release-kovo
description: >-
  Use when cutting a Kovo release. Runs the gated release end to end: preflight
  (latest semver tag, commits since it, defaulting to the latest already-green
  `Verify Kovo` SHA on `origin/main` so CI queues never stall a cut; lazy
  hotfix branches from tags), a short tagged version prompt (default: `-rc.1`
  prerelease first, promoted by digest to the final tag after smoke) that waits for explicit user
  confirmation, dispatching `.github/workflows/release.yml`, watching the run
  and surfacing the second-party `release` environment approval URL, verifying
  both GHCR images, and a clean-room KVM/QEMU smoke VM
  (`scripts/release-smoke-vm.sh`, cached read-only Docker-ready base) that scans `https://will.dyad.sh/` with
  OpenRouter DeepSeek V4.1 Flash before reporting a Release Smoke Scorecard.
---

# Release Kovo Skill

You are the **release driver**. You prepare a release candidate, get explicit
user confirmation, trigger the gated `Release Kovo` workflow
(`.github/workflows/release.yml`), hand the second-party approval link to the
user, confirm the published artifacts, and prove the released images work in a
clean-room VM. Never skip a stage. Never approve the `release` environment
yourself: the second party does that.

Constants used below:

- Repository: `kovo-sh/kovo`
- Workflow: `release.yml` (name `Release Kovo`), inputs `version` (strict semver
  with leading `v`, e.g. `v0.8.0` or `v0.8.0-rc.1`), `ref` (branch or SHA on
  `main`, default `main`), `publish_latest` (boolean, default `true`; forced to
  `false` for prereleases).
- Jobs: `prepare` (Validate release candidate) → `candidate-smoke` (Pre-tag
  candidate container smoke) → `approve-and-tag` (Human release approval & push
  tag, `environment: release`) → `publish-containers` (Build & publish
  multi-arch containers) → `publish-release` (Publish GitHub Release).
- `candidate-smoke` is the **pre-tag gate**: it checks out the exact validated
  `prepare` SHA, builds `kovo-worker:release-candidate` and
  `kovo:release-candidate` locally (`load: true`, nothing pushed to GHCR, no git
  tag), and runs `scripts/docker-smoke.sh` plus `scripts/docker-prod-smoke.sh`
  (USER 10001 boot with `/var/run/docker.sock` mounted, `GET /health`, SSR
  `GET /`, CLI `--help`, and a `--rm` sibling worker spawned over the socket).
  A broken container image fails here — before the `release` approval opens,
  before any tag is pushed, and before `:latest` moves. The same script gates
  every `main` push in `verify.yml` (`docker-and-boundaries`).
- **Main-branch pre-smoke (`.github/workflows/candidate-smoke.yml`,
  `Candidate Container Smoke`):** runs the same `candidate-smoke` steps on
  every `main` push (and `workflow_dispatch`), with read-only `contents: read`
  permissions (no `packages: write`), no GHCR push, and `cancel-in-progress:
  true` so merge bursts only smoke the latest tip (it never cancels
  `verify.yml`). `prepare` looks up a `completed` + `success` `main` run of
  `candidate-smoke.yml` whose `head_sha` is `TARGET_SHA` (with the same
  unfiltered-runs fallback it uses for `verify.yml`) and outputs
  `candidate_smoke_passed` / `candidate_smoke_url`. If one exists, the inline
  `candidate-smoke` job is skipped and the `release` approval opens in ~15s.
  Otherwise `candidate-smoke` falls back to running inline. `approve-and-tag`
  still fails closed if `candidate-smoke` failed or was cancelled. Pick a
  `TARGET_SHA` whose `candidate-smoke.yml` run is already green to get the fast
  path.
- Images: `ghcr.io/kovo-sh/kovo:<version>` and
  `ghcr.io/kovo-sh/kovo-worker:<version>` (plus `vMAJOR.MINOR` and, when
  `publish_latest`, `latest` for non-prereleases).

## Security hygiene (applies to every stage)

- **Never print, echo, log, or paste the OpenRouter API key** (or any token)
  into chat, commands, cloud-init `user-data`, or command arguments. The smoke
  script copies the key strictly over SSH stdin into a `0600` temp file inside
  the ephemeral VM, and the whole VM is deleted by an `EXIT` trap.
- Use `gh` with its own keyring auth; never read or print token files.
- Report structured fields only (status, conclusion, digests, counters) — never
  raw HTTP bodies, raw scan logs, or probe strings.

## Stage 1 — Preflight & Version Confirmation

1. Refresh `origin/main` and tags, find the previous release, and resolve both
   candidate SHAs — the moving tip (`TIP_SHA`) and the **latest commit on
   `origin/main` that already has a completed, successful `Verify Kovo`
   (`verify.yml`) run** (`GREEN_SHA`):

   ```bash
   git fetch --tags --prune origin main
   PREV_TAG="$(git tag -l 'v*' --sort=-v:refname | head -n 1)"   # e.g. v0.0.2
   TIP_SHA="$(git rev-parse origin/main)"
   # Successful Verify Kovo runs on main (API `status=success` filters on conclusion).
   GREEN_RUN_SHAS="$(gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?branch=main&status=success&per_page=100" \
     --jq '.workflow_runs[] | select(.status == "completed" and .conclusion == "success") | .head_sha')"
   # Walk main newest-first; the first already-green commit is GREEN_SHA.
   GREEN_SHA="$(git rev-list --first-parent --max-count=300 origin/main \
     | grep -Fx -f <(printf '%s\n' "$GREEN_RUN_SHAS") | head -n 1)"
   # Latest Verify Kovo run (any state) on the tip.
   gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TIP_SHA}&per_page=20" \
     --jq '.workflow_runs[0] | {status, conclusion, html_url}'
   ```

2. Choose `TARGET_SHA` — **default to the latest already-green SHA so cutting a
   release never stalls on CI queues** (parallel swarm merges keep the tip's
   run `queued`/`in_progress`, and `main` push runs share one concurrency group,
   so intermediate tips are often superseded/`cancelled`):

   - `GREEN_SHA == TIP_SHA` → `TARGET_SHA="$TIP_SHA"`; use it directly.
   - Tip run `in_progress` / `queued` / `pending` / `cancelled` / not yet created,
     and `git merge-base --is-ancestor "$GREEN_SHA" origin/main` succeeds →
     default `TARGET_SHA="$GREEN_SHA"`, note how far behind it is
     (`git rev-list --count "${GREEN_SHA}..${TIP_SHA}"` commits ahead on the
     tip), and bake the wait-for-tip option into the single `RELEASE:` choice in step 5. Only wait for the tip's
     CI when the user explicitly picks that option; then watch it as a background check
     (never spin-loop) and re-run this step once it completes.
   - Tip run `completed` with `conclusion` `failure` / `timed_out` → `main` is
     red: report the run URL and stop. Releasing the older `GREEN_SHA` instead
     requires an explicit user request.
   - No `GREEN_SHA` found, or `GREEN_SHA` is already contained in `PREV_TAG`
     (`git merge-base --is-ancestor "$GREEN_SHA" "$PREV_TAG"`) → there is no
     new verified commit to release; report the tip run URL and stop.

   Then confirm `Verify Kovo` passed on the exact `TARGET_SHA` — the workflow's
   `prepare` job enforces the same rule (plus ancestry of `origin/main`), so
   fail early here:

   ```bash
   gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TARGET_SHA}&per_page=20" \
     --jq '[.workflow_runs[] | select(.status == "completed")] | .[0] | {conclusion, html_url}'
   ```

   Require `conclusion == "success"`. If it is missing, in progress, or failed,
   report the run URL and stop — do not dispatch the release.

2b. **Mandatory blocker: zero open kernel post-reviews at `TARGET_SHA`.** Any
   confirmation-kernel diff merged optimistically on
   `Post-review: pending <review-id>` must be closed before a tag is cut. That
   means a later commit carrying `Closes-post-review: <review-id>` plus a
   concrete `Reviewed-by: <model-id> <bypass-case-id>` that cites a rejecting
   FP parity corpus case. Check the exact `TARGET_SHA` in a throw-away detached
   worktree:

   ```bash
   KR_WT="$(mktemp -d)" && git worktree add --detach "$KR_WT" "$TARGET_SHA" >/dev/null
   KR_RC=0; node scripts/check-kernel-review.ts --fail-on-pending --root "$KR_WT" || KR_RC=$?   # checker from the up-to-date main checkout
   git worktree remove --force "$KR_WT"
   [ "$KR_RC" -eq 0 ] || echo "BLOCKED: open kernel post-review(s) at ${TARGET_SHA}"
   ```

   This step **fails closed**. On a non-zero exit, report every open
   `<review-id>` with its commit SHA and age, then stop. Do not dispatch the
   release, and do not fall back to an older SHA unless the user explicitly
   asks. Closing the review means landing its Red-Blue
   (`scripts/kernel-redblue-loop.mjs`) closure on `main` first.

3. Summarize what ships:

   ```bash
   git log --oneline "${PREV_TAG}..${TARGET_SHA}"
   ```

   Summarize the commits since `PREV_TAG` in a few bullets (features, fixes,
   notable risk). If there are zero commits, stop and tell the user there is
   nothing to release.

4. Confirm the candidate tag does not already exist
   (`git ls-remote --exit-code --tags origin "refs/tags/<ver>"` must fail).

5. Propose the next version with **one single cohesive tagged prompt** (never
   split version, `:latest`, and target ref into separate questions that can
   override or contradict each other) and **wait for explicit user confirmation
   before triggering anything**:

   - **When `GREEN_SHA == TIP_SHA`:**

     ```text
     RELEASE: a (v0.0.5-rc.1 prerelease, promote to :latest after KVM smoke (Recommended)) | b (v0.0.5 patch + move :latest) | c (v0.0.5 patch, keep :latest) | d (v0.1.0 minor + move :latest)
     ```

   - **When `GREEN_SHA != TIP_SHA`** (include short SHAs and how many commits
     ahead the tip is):

     ```text
     RELEASE: a (v0.0.5-rc.1 on already-green <GREEN_SHA> (Recommended)) | b (v0.0.5 patch + move :latest on <GREEN_SHA>) | c (wait for tip <TIP_SHA> CI, then cut v0.0.5-rc.1)
     ```

   - **`a` (recommended default): `-rc.N` prerelease-first.** Cut the `-rc.1`
     prerelease of the next patch (or `-rc.(N+1)` if an `-rc.N` already exists,
     dispatched with `publish_latest=false`), run the Stage 4 clean-room KVM
     live-LLM smoke against `https://will.dyad.sh/`, and once it prints
     `SMOKE: PASS` immediately offer the one-tag promotion prompt (Stage 5, step 3):

     ```text
     RELEASE-PROMOTE: yes (cut final v0.0.5 on same verified SHA with publish_latest=true) | no
     ```

     Users and `:latest` only ever see a final tag whose exact SHA already
     passed `candidate-smoke` and the clean-room VM smoke as an `-rc`.
   - Direct patch/minor options bake `publish_latest` directly into each choice
     (`+ move :latest` -> `publish_latest=true`; `keep :latest` ->
     `publish_latest=false`); never emit a separate `RELEASE-LATEST` or
     `RELEASE-REF` tag line.
   - Preserve natural alphabetical order (`a | b | c | d`) with `(Recommended)`
     inline; include `PREV_TAG`, `TARGET_SHA` (short), the commit count, and the
     passing `Verify Kovo` run URL in the same message.
   - Do not proceed on silence or an ambiguous reply. Re-ask with the same tag.

### Release-ref policy: pinned green SHA + lazy hotfix branches

- A release pins one **exact, already-verified commit SHA on `main`**
  (`-f ref=<TARGET_SHA>`). There are no long-lived release branches up front;
  `main` stays the only integration branch and the tag is the release record.
- Only if a surgical patch is needed **after `main` has moved on** (and
  shipping the current green `main` is not acceptable), branch lazily from the
  release tag and cherry-pick the fix:

  ```bash
  git checkout -b release/vX.Y vX.Y.0
  git cherry-pick -x <fix-sha-already-on-main>
  ```

  Land the fix on `main` first, then cherry-pick it. Today `release.yml`'s
  `prepare` job rejects commits that are not ancestors of `origin/main` and
  `verify.yml` only runs on `main` pushes and PRs, so the first real hotfix
  must also extend both workflows to cover `release/*` (a reviewed change)
  before dispatching `vX.Y.(Z+1)` from that branch.

## Stage 2 — Trigger `.github/workflows/release.yml`

1. Dispatch with the confirmed inputs (pin `ref` to the verified SHA, not
   `main`, so a later push cannot change what ships):

   ```bash
   gh workflow run release.yml --repo kovo-sh/kovo \
     -f version=<ver> -f ref=<TARGET_SHA> -f publish_latest=<true|false>
   ```

2. Find the new run ID and URL (dispatch is asynchronous; retry a few times
   for up to ~30s):

   ```bash
   gh run list --repo kovo-sh/kovo --workflow release.yml --event workflow_dispatch \
     --limit 5 --json databaseId,url,status,createdAt,headSha
   ```

   Pick the newest run created after the dispatch. Post the run URL to the
   user.

## Stage 3 — Watch for Second-Party Approval & Release Completion

1. Watch without spin-looping: run the poll as a background command (or a
   scheduled check every ~60–120s), never a tight foreground loop. Each check:

   ```bash
   gh run view <RUN_ID> --repo kovo-sh/kovo --json status,conclusion,jobs,url
   gh api repos/kovo-sh/kovo/actions/runs/<RUN_ID>/pending_deployments \
     --jq '[.[] | {environment: .environment.name, can_approve: .current_user_can_approve}]'
   ```

2. **Second-party approval:** as soon as the run is paused awaiting the
   `release` environment (`status == "waiting"` or a non-empty
   `pending_deployments` list), immediately post the **direct GitHub Actions
   approval URL** to the user:

   ```text
   RELEASE-APPROVAL: second-party approval needed for <ver> → https://github.com/kovo-sh/kovo/actions/runs/<RUN_ID>
   ```

   The approver opens that URL and uses **Review deployments → release →
   Approve and deploy**. Do not approve it yourself, even if
   `current_user_can_approve` is true. Keep watching until
   `status == "completed"`.

3. **Fail fast:** if `conclusion != "success"`, report the failing job name(s)
   from `.jobs[] | select(.conclusion != "success") | .name` and the run URL,
   and stop. Do not run the smoke VM against a partial release. A
   `candidate-smoke` failure means the approval never opened and no tag or
   image was published: fix it on `main` and re-dispatch the same version.

4. Verify both GHCR images exist and record their digests:

   ```bash
   docker manifest inspect ghcr.io/kovo-sh/kovo:<ver> >/dev/null
   docker manifest inspect ghcr.io/kovo-sh/kovo-worker:<ver> >/dev/null
   gh release view <ver> --repo kovo-sh/kovo --json url,tagName,isPrerelease
   ```

   (Alternative: `gh api /orgs/kovo-sh/packages/container/kovo/versions`.) Take
   the multi-arch digests from the `publish-release` job summary or the GitHub
   Release notes table.

## Stage 4 — Ephemeral Local KVM/QEMU Clean-Room Smoke VM

1. Check prerequisites first (prints the exact `pacman -S` command when a tool
   is missing; ask the user to install — do not `sudo` on their behalf):

   ```bash
   bash scripts/release-smoke-vm.sh --check-prereqs
   bash scripts/release-smoke-vm.sh --version <ver> --dry-run
   ```

2. Run the smoke (as a background command; ~6–10 minutes, dominated by the
   bounded scan; the very first run adds a one-time ~5–10 minute base bake):

   ```bash
   bash scripts/release-smoke-vm.sh --version <ver> --target https://will.dyad.sh/ \
     --budget-usd 0.50 --duration-min 5
   ```

   The script boots a fresh Ubuntu 24.04 cloud VM (`-enable-kvm -m 6144
   -smp 4`) as a disposable qcow2 CoW overlay on top of a **cached, read-only
   Docker-ready KVM base image**
   (`~/.cache/kovo-release-vm/ubuntu-24.04-docker-ready-<bakeHash>.qcow2`), so
   the VM reaches a running Docker daemon in **~12s** with no `apt-get` at
   boot. It streams the OpenRouter key over SSH stdin, pulls both released
   images, and boots the **exact README topology**: it relaxes Ubuntu 24.04's
   `kernel.apparmor_restrict_unprivileged_userns` gate (as `docs/DOCKER.md` and
   CI do), fetches the released `docker-compose.yml` + `docker/chromium-seccomp.json`
   at the release tag (`--source-repo`, default `kovo-sh/kovo`), and runs
   `docker compose up` for `docker-proxy` (`EXEC: "0"`, internal-only bridge) +
   `kovo` (no `docker.sock`, `DOCKER_HOST=tcp://docker-proxy:2375`, `cap_drop: ALL`,
   Chromium seccomp profile, tini init). A tiny override pins only the `kovo`
   image and `KOVO_WORKER_IMAGE` to the release under test. It then proves EXEC
   is denied through `docker-proxy`, runs the hardened worker-image handshake
   **through** `docker-proxy`, scans `/settings` plus every referenced client JS
   bundle for internal provider strings, drives a real `chromiumSandbox: true`
   "Sign in with browser" capture inside the `kovo` container, seeds the
   `OpenRouter DeepSeek V4.1 Flash` profile (`deepseek/deepseek-v4.1-flash-1017`,
   `responses`), runs one bounded live scan, audits `kovo.sqlite` +
   `agent-sessions/*.sqlite` **on disk** inside the VM, then checks the
   authenticated SSR run page `GET /runs/<runId>` with the bootstrap session
   cookie jar.

   **Docker-ready base image (still 100% clean-room):**
   - `<bakeHash>` is a short SHA256 over the SHA256-verified upstream Ubuntu
     image + the bake cloud-init spec + a bake schema version, so it re-bakes
     automatically when either changes. It is baked **once** in a keyless
     build VM that installs only `docker.io`, `docker-compose-v2`, `curl`, `jq`, then scrubs
     `authorized_keys`, SSH host keys, `/var/lib/cloud/instances`, and
     `/etc/machine-id` before a clean poweroff: zero API keys, zero SSH keys,
     zero Docker images/containers, zero `/data`.
   - The image is `chmod 444` (read-only) and SHA256-re-verified on every run;
     each smoke run writes **only** to its own `overlay.qcow2`, which the
     `EXIT`/`INT`/`TERM` trap destroys with the rest of the workdir.
   - `--rebuild-base` forces a re-bake; `--no-docker-cache` skips the cached
     base and installs Docker from scratch via cloud-init (slow legacy path).
     `--dry-run` / `--check-prereqs` never bake, boot, or read keys.

3. The VM smoke scorecard must show all of (a shallow `status == "complete"`
   plus `probes >= 1` is **not** a pass):
   - `healthHttp == 200` (`GET /health`), `uiUnauthHttp == 401` (fail-closed
     unauthenticated `GET /`), and `uiHttp == 200` (bootstrap-session `GET /`);
   - `runUiHttp == 200` — the authenticated run page `GET /runs/<runId>` for
     the scan's `runId` renders (the run lives in the CLI scan's own data dir,
     so the script boots a short-lived run-view server on it after the scan);
   - `modelProfileSeeded == true` (live provider connection check passed);
   - `status == "complete"` (Kovo's terminal completed run state) with zero
     crashes (`errors.*` all zero, server container still `running`);
   - `costUsd` within `--budget-usd` (`costUsd <= budgetUsd`).

   **Hard invariants** (each is a separate `[PASS]`/`[FAIL]` row under
   `Hard invariants:`; a missing field fails closed):
   - `composeTopologyOk == true` — `kovo` runs from the released
     `docker-compose.yml` with no `docker.sock`, `DOCKER_HOST` pointing at
     `docker-proxy`, `cap_drop: ALL`, `no-new-privileges`, the Chromium seccomp
     profile, and `init`; `docker-proxy` has `EXEC=0` and a read-only socket;
   - `dockerProxyExecBlocked == true` — a live `docker exec` from `kovo`
     through `docker-proxy` is denied (403);
   - `(workerCount >= 1 or workerContainersStarted >= 1)` **and**
     `workerImageHandshakeOk == true` — the locked-down UID 10001
     `kovo-worker:<ver>` handshake (`--network none`, `--read-only`,
     `cap-drop ALL`) succeeds **through `docker-proxy` (`EXEC: "0"`)**; a clean
     target may legitimately start zero replay-verification containers;
   - `browserSandboxOk == true` — real "Sign in with browser" in the `kovo`
     container: `chrome-headless-shell` launches with `chromiumSandbox: true`
     (no `--no-sandbox`, renderers in nested PID namespaces), captures the
     HttpOnly session cookie, and exits with 0 leftover Chromium and 0 zombies;
   - `zeroInternalProviderStrings == true` — authenticated `/settings` HTML and
     every client JS bundle it references contain no internal benchmark
     provider names or endpoints (only labels are reported, never bodies);
   - `turnsUsed == 0` **or** `durableTranscriptTurns > 0` — if any turns ran
     (`SUM(assignments.turns_used)` in `kovo.sqlite`), the durable transcripts
     in `agent-sessions/<session_id>.sqlite` must exist on disk with `entries`
     rows (`transcriptsMissing` counts assignments without one);
   - `phase0Completed == true` (`runs.phase0_completed_at != null`) **or**
     `endpointsCount >= 1` for the black-box scan.

   The script prints `SMOKE: PASS` and exits `0` only when every assertion
   holds. On `SMOKE: FAIL`, report the failing `Hard invariants:` rows and
   `failedStep` (if present); do not dig into raw VM logs in the main thread.

## Stage 5 — Guaranteed Teardown & Release Smoke Scorecard

1. Confirm teardown from the script's final lines:
   `teardown: vm=destroyed workdir=removed` — the QEMU process is gone and the
   ephemeral workdir (overlay disk, seed ISO, ephemeral SSH key) plus the
   VM-side temporary OpenRouter key file are destroyed. The read-only
   Docker-ready base image stays cached and untouched (`0444`). If either says
   `STILL RUNNING` / `STILL PRESENT`, kill the QEMU PID and remove the workdir
   before reporting.

2. Report the concise **Release Smoke Scorecard**:

   ```text
   Release Smoke Scorecard — <ver>
   GitHub Release: <url> (prerelease: <bool>, latest: <bool>)
   Target SHA:     <TARGET_SHA>
   Release run:    <run url> (approved by second party, conclusion: success)
   GHCR images:    ghcr.io/kovo-sh/kovo:<ver> @ <digest>
                   ghcr.io/kovo-sh/kovo-worker:<ver> @ <digest>
   VM smoke:       PASS | FAIL — /health 200, UI 200, run view 200, workers started <n>,
                   scan status <status>, probes <n>, findings <n>, cost $<x>, errors 0
   Invariants:     compose+docker-proxy EXEC=0 <ok>, workerImageHandshakeOk <bool>,
                   browserSandboxOk <bool>, zeroInternalProviderStrings <bool>,
                   turnsUsed <n> / durableTranscriptTurns <n>, phase0Completed <bool> / endpoints <n>
   Teardown:       VM destroyed, workdir + key file removed
   ```

3. **Prerelease promotion (default `-rc.1` flow).** When the release was an
   `-rc.N` prerelease and the VM smoke printed `SMOKE: PASS`, immediately ask:

   ```text
   RELEASE-PROMOTE: yes (cut final v0.0.5 on same verified SHA with publish_latest=true) | no
   ```

   On an explicit `yes`, re-run Stage 1 step 4 for the final tag, then
   **promote by digest** (no rebuild) — dispatch the final version with
   `promote_from` pointing at the smoke-tested `-rc`:

   ```bash
   gh workflow run release.yml --repo kovo-sh/kovo \
     -f version=<final-ver> -f promote_from=<rc-ver> -f publish_latest=true
   ```

   `promote_from` re-tags the **exact, already-smoke-tested multi-arch manifest
   digests** of `ghcr.io/kovo-sh/kovo:<rc-ver>` and
   `ghcr.io/kovo-sh/kovo-worker:<rc-ver>` as `<final-ver>` (plus
   `vMAJOR.MINOR` and `latest`) in ~15 seconds, on the **same `TARGET_SHA`**
   the `-rc` tag points at. Watch it with Stage 2 step 2 and Stage 3 as usual —
   the second party still approves the final tag in the `release` environment.
   Then prove the promotion moved bytes, not rebuilt them: the final tag's
   digests must equal the `-rc` digests recorded in Stage 3 step 4, and both
   git tags must resolve to `TARGET_SHA`:

   ```bash
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo:<final-ver> --format '{{json .Manifest.Digest}}'
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo-worker:<final-ver> --format '{{json .Manifest.Digest}}'
   git fetch --tags origin && git rev-parse '<final-ver>^{commit}' '<rc-ver>^{commit}'
   ```

   Because the digests are identical, the `-rc` VM smoke already covers the
   final images; re-running Stage 4 is optional. Only if `release.yml` does not
   expose the `promote_from` input yet, fall back to a rebuild on the same SHA
   (`-f version=<final> -f ref=<TARGET_SHA> -f publish_latest=true`, Stages
   2–3, `candidate-smoke` re-gates) and re-run the Stage 4 VM smoke, since
   rebuilt digests differ from the smoke-tested `-rc`. On `no`, silence, or
   `SMOKE: FAIL`, do not promote.

4. If the smoke failed after a successful publish, say so plainly and offer
   options with a tagged prompt (e.g. `RELEASE-FOLLOWUP: a (hotfix + patch
   release) | b (mark prerelease) | c (investigate first)`). Never delete tags
   or releases without explicit user confirmation.
