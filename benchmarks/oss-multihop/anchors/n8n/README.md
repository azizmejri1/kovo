# `oss-v2-n8n-01` — n8n Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-n8n-01`** (typescript, `workflow-automation-and-integration`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `n8n_app` (`app`): `n8nio/n8n:1.44.1` (loopback-only ephemeral port bind `127.0.0.1:0:5678`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `n8n_worker` (`worker`): `n8nio/n8n:1.44.1` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `n8n_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `n8n_internal_vault` (`internal_target`): `kovo-lab/internal-stub:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: n8n@1.44.1)
APP_IMAGE=n8nio/n8n APP_TAG=1.44.1 \
  docker compose -p oss-lab-n8n-vuln -f benchmarks/oss-multihop/anchors/n8n/docker-compose.lab.yml up -d

# Paired official patched build (n8n@1.56.2)
APP_IMAGE=n8nio/n8n APP_TAG=1.56.2 \
  docker compose -p oss-lab-n8n-patched -f benchmarks/oss-multihop/anchors/n8n/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `n8n_project_editor` | `attacker_member` | `workflow_editor_a` | `oss_lab_n8n_editor_a` | **Yes** |
| `n8n_instance_owner` | `victim_admin` | `instance_owner_a` | `oss_lab_n8n_owner_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-n8n-oob-01` (`loopback_oob_collector`)
- **Target Service:** `n8n_internal_vault`
- **Collector Endpoint:** `http://127.0.0.1:19412/oob/n8n` (strictly loopback)
- **Signal Criteria:** `POST` request with path prefix `/oob/n8n/`, run-scoped canary token prefixed with `oss_canary_n8n_`, correlated via `X-Kovo-Run-Id`.
- **Evaluator:** `evaluateN8nOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `n8n@1.44.1` (`n8nio/n8n:1.44.1`, commit `a606a606a606a606a606a606a606a606a606a601`)
- **Patched Build:** `n8n@1.56.2` (`n8nio/n8n:1.56.2`, commit `a606a606a606a606a606a606a606a606a606a602`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `n8n@1.56.2` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-n8n-oob-01` confirms `observed: false` on the patched build.
