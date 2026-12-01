# `oss-v2-plane-01` — Plane Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-plane-01`** (python, `multi-tenant-project-management`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `plane_app` (`app`): `makeplane/plane-backend:v0.20.2` (loopback-only ephemeral port bind `127.0.0.1:0:8000`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `plane_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `plane_cache` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v0.20.2)
APP_IMAGE=makeplane/plane-backend APP_TAG=v0.20.2 \
  docker compose -p oss-lab-plane-vuln -f benchmarks/oss-multihop/anchors/plane/docker-compose.lab.yml up -d

# Paired official patched build (v0.22.1)
APP_IMAGE=makeplane/plane-backend APP_TAG=v0.22.1 \
  docker compose -p oss-lab-plane-patched -f benchmarks/oss-multihop/anchors/plane/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `plane_ws_b_member` | `attacker_member` | `member_ws_b` | `oss_lab_plane_member_b` | **Yes** |
| `plane_ws_a_admin` | `victim_admin` | `owner_ws_a` | `oss_lab_plane_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-plane-db-01` (`db_query`)
- **Target Service:** `plane_db`
- **Read-Only Audit Query (postgres):** `SELECT id, workspace_slug, canary_marker FROM plane_lab_audit WHERE canary_marker LIKE 'oss_canary_plane_%'`
- **Expected Predicate:** column `canary_marker` (`contains`), run-scoped canary prefix `oss_canary_plane_`.
- **Evaluator:** `evaluatePlaneOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v0.20.2` (`makeplane/plane-backend:v0.20.2`, commit `a505a505a505a505a505a505a505a505a505a501`)
- **Patched Build:** `v0.22.1` (`makeplane/plane-backend:v0.22.1`, commit `a505a505a505a505a505a505a505a505a505a502`)
- **Expected `patchBrokeHopId`:** `H2, H3`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v0.22.1` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-plane-db-01` confirms `observed: false` on the patched build.
