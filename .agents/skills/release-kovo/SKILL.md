---
name: release-kovo
description: >-
  Use when cutting a Kovo release. Runs the gated release end to end: preflight
  (latest semver tag, commits since it, green `Verify Kovo` CI on the target
  `origin/main` SHA), a short tagged version prompt that waits for explicit user
  confirmation, dispatching `.github/workflows/release.yml`, watching the run
  and surfacing the second-party `release` environment approval URL, verifying
  both GHCR images, and a clean-room KVM/QEMU smoke VM
  (`scripts/release-smoke-vm.sh`) that scans `https://will.dyad.sh/` with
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
- Jobs: `prepare` (Validate release candidate) → `approve-and-tag` (Human
  release approval & push tag, `environment: release`) → `publish-containers`
  (Build & publish multi-arch containers) → `publish-release` (Publish GitHub
  Release).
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

1. Refresh tags and find the previous release:

   ```bash
   git fetch --tags --prune origin
   PREV_TAG="$(git tag -l 'v*' --sort=-v:refname | head -n 1)"   # e.g. v0.0.2
   TARGET_SHA="$(git rev-parse origin/main)"
   git log --oneline "${PREV_TAG}..origin/main"
   ```

   Summarize the commits since `PREV_TAG` in a few bullets (features, fixes,
   notable risk). If there are zero commits, stop and tell the user there is
   nothing to release.

2. Confirm `Verify Kovo` (`verify.yml`) passed on the exact target SHA — the
   workflow's `prepare` job enforces the same rule, so fail early here:

   ```bash
   gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TARGET_SHA}&per_page=20" \
     --jq '[.workflow_runs[] | select(.status == "completed")] | .[0] | {conclusion, html_url}'
   ```

   Require `conclusion == "success"`. If it is missing, in progress, or failed,
   report the run URL and stop — do not dispatch the release.

3. Confirm the candidate tag does not already exist
   (`git ls-remote --exit-code --tags origin "refs/tags/<ver>"` must fail).

4. Propose the next version with the repo's short tagged reply format and
   **wait for explicit user confirmation before triggering anything**:

   ```text
   RELEASE-VER: a (v0.0.3 patch) | b (v0.1.0 minor) | c (v0.0.3-rc.1 prerelease)
   RELEASE-LATEST: yes | no
   ```

   - `a` patch bump, `b` minor bump, `c` prerelease `-rc.1` of the patch bump.
   - `RELEASE-LATEST` maps to `publish_latest`; prereleases always force `no`.
   - Include `PREV_TAG`, `TARGET_SHA` (short), the commit count, and the passing
     `Verify Kovo` run URL in the same message.
   - Do not proceed on silence or an ambiguous reply. Re-ask with the same tags.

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
   and stop. Do not run the smoke VM against a partial release.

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

2. Run the smoke (as a background command; it takes ~10–20 minutes including
   first-time image download):

   ```bash
   bash scripts/release-smoke-vm.sh --version <ver> --target https://will.dyad.sh/ \
     --budget-usd 0.50 --duration-min 5
   ```

   The script boots a fresh Ubuntu 24.04 cloud VM (`-enable-kvm -m 6144
   -smp 4`) from a cached, SHA256-verified base image and a per-run qcow2
   overlay, installs Docker through a secret-free cloud-init seed, streams the
   OpenRouter key over SSH stdin, pulls both released images, starts the
   `kovo` server container with `/var/run/docker.sock` mounted so it spawns
   `ghcr.io/kovo-sh/kovo-worker:<ver>` siblings, seeds the
   `OpenRouter DeepSeek V4.1 Flash` profile (`deepseek/deepseek-v4.1-flash-1017`,
   `responses`), and runs one bounded live scan.

3. The VM smoke scorecard must show all of:
   - `healthHttp == 200` (`GET /health`) and `uiHttp == 200` (`GET /`);
   - `modelProfileSeeded == true` (live provider connection check passed);
   - `status == "complete"` (Kovo's terminal completed run state) with zero
     crashes (`errors.*` all zero, server container still `running`);
   - `workerContainersStarted >= 1` (Docker worker container spawned cleanly);
   - `costUsd` within `--budget-usd`.

   The script prints `SMOKE: PASS` and exits `0` only when every assertion
   holds. On `SMOKE: FAIL`, report the failing fields and `failedStep` (if
   present); do not dig into raw VM logs in the main thread.

## Stage 5 — Guaranteed Teardown & Release Smoke Scorecard

1. Confirm teardown from the script's final lines:
   `teardown: vm=destroyed workdir=removed` — the QEMU process is gone and the
   ephemeral workdir (overlay disk, seed ISO, ephemeral SSH key) plus the
   VM-side temporary OpenRouter key file are destroyed. If either says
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
   VM smoke:       PASS | FAIL — /health 200, UI 200, workers started <n>,
                   scan status <status>, probes <n>, findings <n>, cost $<x>, errors 0
   Teardown:       VM destroyed, workdir + key file removed
   ```

3. If the smoke failed after a successful publish, say so plainly and offer
   options with a tagged prompt (e.g. `RELEASE-FOLLOWUP: a (hotfix + patch
   release) | b (mark prerelease) | c (investigate first)`). Never delete tags
   or releases without explicit user confirmation.
