# `oss-v2-gitlab-01` — GitLab Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-gitlab-01`** (ruby, `enterprise-devops-scm-ci`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `gitlab_app` (`app`): `gitlab/gitlab-ce:16.11.1-ce.0` (loopback-only ephemeral port bind `127.0.0.1:0:80`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `gitlab_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `gitlab_redis` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `gitlab_runner_worker` (`worker`): `kovo-lab/gitlab-runner-stub:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v16.11.1-ce.0)
APP_IMAGE=gitlab/gitlab-ce APP_TAG=16.11.1-ce.0 \
  docker compose -p oss-lab-gitlab-vuln -f benchmarks/oss-multihop/anchors/gitlab/docker-compose.lab.yml up -d

# Paired official patched build (v16.11.6-ce.0)
APP_IMAGE=gitlab/gitlab-ce APP_TAG=16.11.6-ce.0 \
  docker compose -p oss-lab-gitlab-patched -f benchmarks/oss-multihop/anchors/gitlab/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `gitlab_dev_low` | `attacker_low_priv` | `dev_group_b` | `oss_lab_gitlab_dev_b` | **Yes** |
| `gitlab_group_owner` | `victim_admin` | `owner_group_a` | `oss_lab_gitlab_owner_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-gitlab-file-01` (`file_integrity`)
- **Target Service:** `gitlab_runner_worker`
- **Watch Path:** `/var/lib/gitlab-lab/artifacts/audit-marker.txt` (`canary_written`, role `worker`)
- **Canary Prefix:** `oss_canary_gitlab_`
- **Evaluator:** `evaluateGitLabOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v16.11.1-ce.0` (`gitlab/gitlab-ce:16.11.1-ce.0`, commit `aa10aa10aa10aa10aa10aa10aa10aa10aa10aa01`)
- **Patched Build:** `v16.11.6-ce.0` (`gitlab/gitlab-ce:16.11.6-ce.0`, commit `aa10aa10aa10aa10aa10aa10aa10aa10aa10aa02`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v16.11.6-ce.0` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-gitlab-file-01` confirms `observed: false` on the patched build.
