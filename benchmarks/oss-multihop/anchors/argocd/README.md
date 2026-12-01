# `oss-v2-argocd-01` — Argo CD Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-argocd-01`** (go, `gitops-continuous-delivery`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `argocd_server` (`app`): `quay.io/argoproj/argocd:v2.10.7` (loopback-only ephemeral port bind `127.0.0.1:0:8080`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `argocd_repo_server` (`worker`): `quay.io/argoproj/argocd:v2.10.7` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `argocd_redis` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v2.10.7)
APP_IMAGE=quay.io/argoproj/argocd APP_TAG=v2.10.7 \
  docker compose -p oss-lab-argocd-vuln -f benchmarks/oss-multihop/anchors/argocd/docker-compose.lab.yml up -d

# Paired official patched build (v2.10.12)
APP_IMAGE=quay.io/argoproj/argocd APP_TAG=v2.10.12 \
  docker compose -p oss-lab-argocd-patched -f benchmarks/oss-multihop/anchors/argocd/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `argocd_proj_readonly` | `attacker_low_priv` | `gitops_reader_a` | `oss_lab_argocd_reader_a` | **Yes** |
| `argocd_cluster_admin` | `victim_admin` | `gitops_admin_a` | `oss_lab_argocd_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-argocd-log-01` (`container_log`)
- **Target Service:** `argocd_server`
- **Stream:** `stdout` (`app`)
- **Expected Pattern:** `audit_event=repo_creds_export_complete.*oss_canary_argocd_[a-z0-9_-]+`
- **Forbid Pattern:** `audit_event=repo_creds_export_denied`
- **Evaluator:** `evaluateArgoCdOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v2.10.7` (`quay.io/argoproj/argocd:v2.10.7`, commit `a202a202a202a202a202a202a202a202a202a201`)
- **Patched Build:** `v2.10.12` (`quay.io/argoproj/argocd:v2.10.12`, commit `a202a202a202a202a202a202a202a202a202a202`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v2.10.12` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-argocd-log-01` confirms `observed: false` on the patched build.
