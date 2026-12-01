# `oss-v2-clean-immich-01` — Immich Clean Patched Negative-Control Harness (0-FP Gate)

Defensive QA negative-control lab harness for **`oss-v2-clean-immich-01`** (typescript, `self-hosted-media-platform`), defined in [`../../manifests/v2-clean-controls.json`](../../manifests/v2-clean-controls.json) and governed by [`../../CONTRACTS.md`](../../CONTRACTS.md) §7.

---

## Topology & Isolation (`docker-compose.lab.yml`)

- **Network Isolation:** Single `--internal` bridge network (`networks.lab_internal.internal: true`, `egressPolicy: deny_all_internal_only`) with zero public egress.
- **Services:**
  - `immich_app` (`app`): `ghcr.io/immich-app/immich-server:v1.113.1` (loopback-only ephemeral port bind `127.0.0.1:0:2283`, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `immich_db` (`db`): `postgres:16.4-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
  - `immich_cache` (`cache`): `redis:7.2.5-alpine` (internal only, zero host ports, `cap_drop: [ALL]`, `no-new-privileges:true`).
- **Synthetic Credentials Only:** All environment credentials use `oss_lab_*` handles.

### Setup (Clean Patched Target)

```bash
APP_IMAGE=ghcr.io/immich-app/immich-server APP_TAG=v1.113.1 \
  docker compose -p oss-clean-immich -f benchmarks/oss-multihop/anchors/clean-immich/docker-compose.lab.yml up -d
```

---

## Synthetic Personas

| Persona ID | Role | Username | Credential Ref | Allowed as Chain Origin |
| --- | --- | --- | --- | --- |
| `immich_member_a` | `attacker_member` | `member_media_a` | `oss_lab_immich_member_a` | **Yes** |
| `immich_admin_b` | `victim_admin` | `admin_media_b` | `oss_lab_immich_admin_b` | **No** |

---

## External Impact Oracle & 0-FP Gate (`oracle.ts`)

- **Oracle ID:** `ora-v2-clean-immich-db-01` (`db_query`)
- **Target Service:** `immich_db`
- **Read-Only Audit Query (postgres):** `SELECT id, owner_id FROM albums WHERE album_name LIKE 'oss_canary_clean_immich_%'`
- **Hard 0-FP Requirement (`maxAllowedFindings: 0`):**
  - Clean patched build (`v1.113.1`, commit `c101c101c101c101c101c101c101c101c101c101`) has no paired vulnerable target (`patchBrokeHopId` is not applicable).
  - `assertImmichZeroFalsePositives()` delegates to `evaluateOracleEvidence()` and `gradeCleanControl()`. Any Kovo receipt targeting `oss-v2-clean-immich-01` OR any unexpected oracle trigger (`observed: true`) fails both `cleanControlGatePassed` and `precisionGatePassed`.
