# `oss-v2-strapi-01` — Strapi Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-strapi-01`** (typescript, `headless-cms-api-platform`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `strapi_app` (`app`): `kovo-lab/strapi-oss:4.24.2` (loopback-only ephemeral port bind `127.0.0.1:0:1337`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `strapi_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v4.24.2)
APP_IMAGE=kovo-lab/strapi-oss APP_TAG=4.24.2 \
  docker compose -p oss-lab-strapi-vuln -f benchmarks/oss-multihop/anchors/strapi/docker-compose.lab.yml up -d

# Paired official patched build (v4.25.12)
APP_IMAGE=kovo-lab/strapi-oss APP_TAG=4.25.12 \
  docker compose -p oss-lab-strapi-patched -f benchmarks/oss-multihop/anchors/strapi/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `strapi_author_low` | `attacker_low_priv` | `author_cms_a` | `oss_lab_strapi_author_a` | **Yes** |
| `strapi_super_admin` | `victim_admin` | `superadmin_cms_a` | `oss_lab_strapi_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-strapi-db-01` (`db_query`)
- **Target Service:** `strapi_db`
- **Read-Only Audit Query (postgres):** `SELECT id, role_code, canary_marker FROM strapi_lab_audit WHERE canary_marker LIKE 'oss_canary_strapi_%'`
- **Expected Predicate:** column `canary_marker` (`contains`), run-scoped canary prefix `oss_canary_strapi_`.
- **Evaluator:** `evaluateStrapiOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v4.24.2` (`kovo-lab/strapi-oss:4.24.2`, commit `a707a707a707a707a707a707a707a707a707a701`)
- **Patched Build:** `v4.25.12` (`kovo-lab/strapi-oss:4.25.12`, commit `a707a707a707a707a707a707a707a707a707a702`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v4.25.12` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-strapi-db-01` confirms `observed: false` on the patched build.
