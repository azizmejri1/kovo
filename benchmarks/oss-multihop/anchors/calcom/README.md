# `oss-v2-calcom-01` — Cal.com Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-calcom-01`** (typescript, `multi-tenant-scheduling-saas`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `calcom_app` (`app`): `calcom/cal.com:v4.1.12` (loopback-only ephemeral port bind `127.0.0.1:0:3000`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `calcom_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `calcom_internal_hook` (`internal_target`): `kovo-lab/internal-stub:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v4.1.12)
APP_IMAGE=calcom/cal.com APP_TAG=v4.1.12 \
  docker compose -p oss-lab-calcom-vuln -f benchmarks/oss-multihop/anchors/calcom/docker-compose.lab.yml up -d

# Paired official patched build (v4.3.8)
APP_IMAGE=calcom/cal.com APP_TAG=v4.3.8 \
  docker compose -p oss-lab-calcom-patched -f benchmarks/oss-multihop/anchors/calcom/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `calcom_tenant_b_member` | `attacker_member` | `scheduler_tenant_b` | `oss_lab_calcom_member_b` | **Yes** |
| `calcom_tenant_a_admin` | `victim_admin` | `owner_tenant_a` | `oss_lab_calcom_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-calcom-oob-01` (`loopback_oob_collector`)
- **Target Service:** `calcom_internal_hook`
- **Collector Endpoint:** `http://127.0.0.1:19413/oob/calcom` (strictly loopback)
- **Signal Criteria:** `POST` request with path prefix `/oob/calcom/`, run-scoped canary token prefixed with `oss_canary_calcom_`, correlated via `X-Kovo-Run-Id`.
- **Evaluator:** `evaluateCalcomOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v4.1.12` (`calcom/cal.com:v4.1.12`, commit `a808a808a808a808a808a808a808a808a808a801`)
- **Patched Build:** `v4.3.8` (`calcom/cal.com:v4.3.8`, commit `a808a808a808a808a808a808a808a808a808a802`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v4.3.8` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-calcom-oob-01` confirms `observed: false` on the patched build.
