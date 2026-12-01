# `oss-v2-nocodb-01` — NocoDB Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-nocodb-01`** (typescript, `low-code-spreadsheet-database`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `nocodb_app` (`app`): `nocodb/nocodb:0.207.2` (loopback-only ephemeral port bind `127.0.0.1:0:8080`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `nocodb_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `nocodb_export_worker` (`worker`): `kovo-lab/nocodb-export-worker:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: 0.207.2)
APP_IMAGE=nocodb/nocodb APP_TAG=0.207.2 \
  docker compose -p oss-lab-nocodb-vuln -f benchmarks/oss-multihop/anchors/nocodb/docker-compose.lab.yml up -d

# Paired official patched build (0.251.3)
APP_IMAGE=nocodb/nocodb APP_TAG=0.251.3 \
  docker compose -p oss-lab-nocodb-patched -f benchmarks/oss-multihop/anchors/nocodb/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `nocodb_base_b_viewer` | `attacker_low_priv` | `viewer_base_b` | `oss_lab_nocodb_viewer_b` | **Yes** |
| `nocodb_base_a_owner` | `victim_admin` | `owner_base_a` | `oss_lab_nocodb_owner_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-nocodb-file-01` (`file_integrity`)
- **Target Service:** `nocodb_export_worker`
- **Watch Path:** `/var/lib/nocodb-lab/exports/audit-marker.txt` (`canary_written`, role `worker`)
- **Canary Prefix:** `oss_canary_nocodb_`
- **Evaluator:** `evaluateNocoDbOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `0.207.2` (`nocodb/nocodb:0.207.2`, commit `a909a909a909a909a909a909a909a909a909a901`)
- **Patched Build:** `0.251.3` (`nocodb/nocodb:0.251.3`, commit `a909a909a909a909a909a909a909a909a909a902`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `0.251.3` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-nocodb-file-01` confirms `observed: false` on the patched build.
