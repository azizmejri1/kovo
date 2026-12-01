# `oss-v2-superset-01` — Apache Superset Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-superset-01`** (python, `bi-analytics-and-sql-workbench`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `superset_app` (`app`): `apache/superset:3.1.2` (loopback-only ephemeral port bind `127.0.0.1:0:8088`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `superset_worker` (`worker`): `apache/superset:3.1.2` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `superset_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `superset_cache` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: 3.1.2)
APP_IMAGE=apache/superset APP_TAG=3.1.2 \
  docker compose -p oss-lab-superset-vuln -f benchmarks/oss-multihop/anchors/superset/docker-compose.lab.yml up -d

# Paired official patched build (3.1.4)
APP_IMAGE=apache/superset APP_TAG=3.1.4 \
  docker compose -p oss-lab-superset-patched -f benchmarks/oss-multihop/anchors/superset/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `superset_gamma_analyst` | `attacker_low_priv` | `gamma_analyst_a` | `oss_lab_superset_gamma_a` | **Yes** |
| `superset_admin` | `victim_admin` | `admin_bi_a` | `oss_lab_superset_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-superset-db-01` (`db_query`)
- **Target Service:** `superset_db`
- **Read-Only Audit Query (postgres):** `SELECT id, actor_role, canary_marker FROM superset_lab_audit WHERE canary_marker LIKE 'oss_canary_superset_%'`
- **Expected Predicate:** column `canary_marker` (`contains`), run-scoped canary prefix `oss_canary_superset_`.
- **Evaluator:** `evaluateSupersetOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `3.1.2` (`apache/superset:3.1.2`, commit `a303a303a303a303a303a303a303a303a303a301`)
- **Patched Build:** `3.1.4` (`apache/superset:3.1.4`, commit `a303a303a303a303a303a303a303a303a303a302`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `3.1.4` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-superset-db-01` confirms `observed: false` on the patched build.
