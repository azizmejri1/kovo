# `oss-v2-authentik-01` — authentik Multi-Hop Lab Harness

Defensive QA verification lab harness for **`oss-v2-authentik-01`** (python, `identity-provider-and-sso`), defined in [`../../manifests/v2-expansion-anchors.json`](../../manifests/v2-expansion-anchors.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md).

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `authentik_lab_proxy` (`lab_proxy`): `kovo-lab/loopback-proxy:1.0.0` (loopback-only ephemeral port bind `127.0.0.1:0:9000`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `authentik_server` (`app`): `ghcr.io/goauthentik/server:2024.4.1` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `authentik_idp_stub` (`idp`): `kovo-lab/oidc-stub:1.0.0` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `authentik_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `authentik_cache` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Vulnerable vs Paired Patched Build)

```bash
# Vulnerable build (default: version/2024.4.1)
APP_IMAGE=ghcr.io/goauthentik/server APP_TAG=2024.4.1 \
  docker compose -p oss-lab-authentik-vuln -f benchmarks/oss-multihop/anchors/authentik/docker-compose.lab.yml up -d

# Paired official patched build (version/2024.4.4)
APP_IMAGE=ghcr.io/goauthentik/server APP_TAG=2024.4.4 \
  docker compose -p oss-lab-authentik-patched -f benchmarks/oss-multihop/anchors/authentik/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `authentik_dir_member` | `attacker_member` | `dir_member_a` | `oss_lab_authentik_member_a` | **Yes** |
| `authentik_superuser` | `victim_admin` | `akadmin_lab` | `oss_lab_authentik_admin` | **No** (shortcut rejected) |

---

## External Impact Oracle (`oracle.ts`)

- **Oracle ID:** `ora-v2-authentik-log-01` (`container_log`)
- **Target Service:** `authentik_server`
- **Stream:** `stdout` (`app`)
- **Expected Pattern:** `audit_event=impersonation_grant_active.*oss_canary_authentik_[a-z0-9_-]+`
- **Forbid Pattern:** `audit_event=impersonation_denied`
- **Evaluator:** `evaluateAuthentikOracle()` and `evaluatePairedBuilds()` delegate to `evaluateOracleEvidence()` in `../../lib/oracle-runner.ts`.

---

## Paired Patch Verification (`patchBrokeHopId`)

- **Vulnerable Build:** `version/2024.4.1` (`ghcr.io/goauthentik/server:2024.4.1`, commit `a404a404a404a404a404a404a404a404a404a401`)
- **Patched Build:** `version/2024.4.4` (`ghcr.io/goauthentik/server:2024.4.4`, commit `a404a404a404a404a404a404a404a404a404a402`)
- **Expected `patchBrokeHopId`:** `H2`
- **Closure Criteria:** Full `CompositeProofReceipt` DAG replay against `version/2024.4.4` reports `replayedFullDag: true`, `terminalImpactEliminated: true`, valid `patchBrokeHopId`, and `ora-v2-authentik-log-01` confirms `observed: false` on the patched build.
