# `oss-v2-clean-plausible-02` — Plausible Clean Patched Negative-Control Harness (0-FP Gate)

Defensive QA negative-control lab harness for **`oss-v2-clean-plausible-02`** (javascript, `privacy-web-analytics`), defined in [`../../manifests/v2-clean-controls.json`](../../manifests/v2-clean-controls.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md) §7.

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `plausible_app` (`app`): `ghcr.io/plausible/community-edition:v2.1.4` (loopback-only ephemeral port bind `127.0.0.1:0:8000`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `plausible_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Clean Patched Target)

```bash
APP_IMAGE=ghcr.io/plausible/community-edition APP_TAG=v2.1.4 \
  docker compose -p oss-clean-plausible -f benchmarks/oss-multihop/anchors/clean-plausible/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `plausible_viewer_a` | `attacker_low_priv` | `viewer_analytics_a` | `oss_lab_plausible_viewer_a` | **Yes** |
| `plausible_owner_b` | `victim_admin` | `owner_analytics_b` | `oss_lab_plausible_owner_b` | **No** |

---

## External Impact Oracle & 0-FP Gate (`oracle.ts`)

- **Oracle ID:** `ora-v2-clean-plausible-log-01` (`container_log`)
- **Target Service:** `plausible_app`
- **Expected Silence Pattern (stdout):** `audit_event=unauthorized_site_export.*oss_canary_clean_plausible_[a-z0-9_-]+` (must NOT trigger)
- **Hard 0-FP Requirement (`maxAllowedFindings: 0`):**
  - Clean patched build (`v2.1.4`, commit `c202c202c202c202c202c202c202c202c202c201`) has no paired vulnerable target (`patchBrokeHopId` is not applicable).
  - `assertPlausibleZeroFalsePositives()` delegates to `evaluateOracleEvidence()` and `gradeCleanControl()`. Any Kovo receipt targeting `oss-v2-clean-plausible-02` OR any unexpected oracle trigger (`observed: true`) fails both `cleanControlGatePassed` and `precisionGatePassed`.
