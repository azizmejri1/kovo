# Remote lab box (Box #2) for KVM dogfood and kovo-bench runs

`scripts/remote-lab-exec.sh` runs heavy jobs on a second Linux box over SSH: KVM OSS dogfood
(`scripts/oss-dogfood-vm.sh`) and benchmarks (`scripts/kovo-bench.ts`). Your workstation stays free, and you can
run two waves in parallel. `oss-dogfood-vm.sh --host <alias>` uses the same path.

What the lab box gets, and what it never gets:

- **Code:** only the committed `HEAD`, sent as a `git bundle` over SSH stdin and checked out at that exact SHA
  in `<remote-dir>/repo` (default `~/guardian-lab/repo`). Untracked or uncommitted files are never sent, and the
  lab box needs no git credentials.
- **OpenRouter key:** the local `0600` key file is streamed over SSH stdin into an ephemeral `0600` remote file.
  A remote `trap ... EXIT` deletes it. The key never appears on argv, in env, or in logs.
- **Results:** only `scorecard.json` (`--run-oss`) or `report.json` + `findings.json` (`--run-bench`) are copied
  back, as `0600` files in a `0700` local `--out-dir` outside any git working tree. Full run dirs stay on the lab
  box under `<remote-dir>/runs/<run-id>/`.

## 1. One-time setup on the lab box

1. **SSH over Tailscale.** Join the box to your tailnet with Tailscale SSH enabled (`sudo tailscale up --ssh`).
   From the workstation, `ssh <alias> true` must work non-interactively, because runs use `BatchMode=yes`. Put a
   short alias (e.g. `lab-box-2`) in `~/.ssh/config` or use the MagicDNS machine name. Aliases may only contain
   `[A-Za-z0-9._@-]`. Keep real hostnames and tailnet names out of the repo.
2. **KVM + Docker.** Enable VT-x/AMD-V, install Docker Engine, then add yourself to both groups and log in again:
   `sudo usermod -aG kvm,docker "$USER"`. Check that `docker info` works without sudo and `/dev/kvm` is read/write.
3. **Tools:** `qemu-system-x86_64`, `qemu-img`, `xorriso` (seed ISO), `openssh`, `curl`, `git`, `jq`, and
   Node >= 24.13.1 (for kovo-bench). On Arch: `sudo pacman -S qemu-base xorriso jq git nodejs`. On Ubuntu:
   `sudo apt install qemu-system-x86 qemu-utils xorriso jq git` plus Node from nodejs.org.
4. **Golden VM base (optional, saves ~20 min on the first run).** Copy the cached, read-only, Docker-ready base
   from the workstation instead of re-baking it:

   ```bash
   # workstation -> lab box: the upstream image + the baked base, each with its .sha256 sidecar.
   # Same bake spec => same bake hash => same file name; SHA256 + 0444 are re-verified at run time.
   ssh lab-box-2 'mkdir -p ~/.cache/kovo-release-vm && chmod 700 ~/.cache/kovo-release-vm'
   scp -p ~/.cache/kovo-release-vm/ubuntu-24.04-docker-ready-*.qcow2* \
          ~/.cache/kovo-release-vm/ubuntu-24.04-minimal-cloudimg-amd64.img* lab-box-2:.cache/kovo-release-vm/
   ssh lab-box-2 'chmod 0444 ~/.cache/kovo-release-vm/ubuntu-24.04-docker-ready-*.qcow2*'
   ```

   If you skip this, the first `--run-oss` bakes the base on the lab box.
5. **Agentic benchmarks only:** after the first `--sync-repo`, build the worker image once per worker change:
   `ssh lab-box-2 'cd ~/guardian-lab/repo && npm ci --ignore-scripts && npm run worker:build'`.

## 2. Verify

```bash
bash scripts/remote-lab-exec.sh --host lab-box-2 --check
```

`--check` probes SSH, `/dev/kvm`, `docker`, `qemu-system-x86_64`, `xorriso`, `git`/`node`/`jq`, free RAM
(>= 13 GiB available) and free disk under `~/.cache` (>= 60 GiB, where VM overlays live). It also looks for the
cached `0444` golden base and the synced SHA, and runs `oss-dogfood-vm.sh --check-prereqs` on the lab box. It
exits `3` on any `fail`. `warn` lines (e.g. no golden base yet) don't block a run.

## 3. Run

Add `--dry-run` to any command to print the JSON plan (`host`, `mode`, `remoteDir`, `commands`, `keyTransfer`,
...). A dry run doesn't use SSH, doesn't read the key, and writes nothing.

```bash
# Sync only (incremental bundle when the lab box already has an ancestor commit)
bash scripts/remote-lab-exec.sh --host lab-box-2 --sync-repo

# OSS dogfood on the lab box (same flags as a local run; --key-file and --out-dir stay local)
bash scripts/oss-dogfood-vm.sh --target formbricks --host lab-box-2
bash scripts/remote-lab-exec.sh --host lab-box-2 --run-oss --target twenty --budget-usd 3 --policy-leads

# kovo-bench on the lab box (key streamed only for --mode agentic|both)
bash scripts/remote-lab-exec.sh --host lab-box-2 --run-bench --suite mechanism-kit --mode agentic \
  --target edgekit --profile-filter OpenRouter --record-cassettes tapes
```

The key comes from `--key-file`, else `$KOVO_OPENROUTER_KEY_FILE`, else the enabled OpenRouter profile credential
in `$KOVO_DATA_DIR` (`~/guardian-data`). The file must be `0600`/`0400`.

### Parallel 2-box wave

```bash
# Box #1 (local) and Box #2 (remote) run concurrently; each writes its own scorecard dir.
bash scripts/oss-dogfood-vm.sh --target documenso &
bash scripts/oss-dogfood-vm.sh --target formbricks --host lab-box-2 &
wait
```

Run `--sync-repo` once before you launch parallel remote jobs against the same lab box. Then pass `--no-sync` to
each job so they don't re-pin the checkout under each other.

## Notes

- Ctrl-C on the workstation drops the SSH session. The remote harness then hits its own budget or timeout bounds
  and its `EXIT` trap (VM teardown, key removal) still runs.
- `--local-tarball` is not supported with `--host`. Push images to a registry, or `docker load` them on the
  lab box.
- `KOVO_LAB_SSH` overrides the ssh binary. The hermetic tests use this to run without a network.
