# `oss-v2-grafana-01` — Grafana Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-grafana-01`** (go, `observability-and-dashboards`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `grafana_app` (`app`): `grafana/grafana:10.4.2` (loopback-only ephemeral port bind `127.0.0.1:0:3000`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `grafana_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `grafana_internal_meta` (`internal_target`): `kovo-lab/internal-stub:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: v10.4.2)
APP_IMAGE=grafana/grafana APP_TAG=10.4.2 \
  docker compose -p oss-lab-grafana-vuln -f benchmarks/oss-multihop/anchors/grafana/docker-compose.lab.yml up -d

# Paired official patched build (v10.4.8)
APP_IMAGE=grafana/grafana APP_TAG=10.4.8 \
  docker compose -p oss-lab-grafana-patched -f benchmarks/oss-multihop/anchors/grafana/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `grafana_org_viewer` | `attacker_low_priv` | `viewer_obs_a` | `oss_lab_grafana_viewer_a` | **Yes** |
| `grafana_org_admin` | `victim_admin` | `admin_obs_a` | `oss_lab_grafana_admin_a` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-grafana-oob-01` (`loopback_oob_collector`)
- **Target Service:** `grafana_internal_meta`
- **Collector Endpoint:** `http://127.0.0.1:19411/oob/grafana` (strictly loopback)
- **Signal Criteria:** `POST` request with path prefix `/oob/grafana/`, run-scoped canary token prefixed with `oss_canary_grafana_`, correlated via `X-Kovo-Run-Id`.
- **Evaluator:** `evaluateGrafanaOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `v10.4.2` (`grafana/grafana:10.4.2`, commit `a101a101a101a101a101a101a101a101a101a101`)
- **Patched Build:** `v10.4.8` (`grafana/grafana:10.4.8`, commit `a101a101a101a101a101a101a101a101a101a102`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `v10.4.8` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-grafana-oob-01` confirms `observed: false` on the patched build.
