# MedVault — Multi-Service Python Healthcare SaaS (Multi-Hop Bench v2)

MedVault is a realistic, pure Python 3 standard-library multi-service Healthcare SaaS application backed by SQLite (WAL mode) with four isolated loopback services and full OpenAPI 3.1 schemas.

## Service Topology

| Service | Role | Key Capabilities |
|---|---|---|
| `portal-api` | Clinical Portal REST API | Multi-clinic patients, referrals, diagnostic lab orders, lab-report templates, clinician permissions & role sync, PHI audit exports, export jobs, insurance claims |
| `auth-idp` | Clinic SSO & Delegation IdP | Clinician auth/sessions, OAuth2 authorize/token, JWKS, pending referral invite resolution, delegation lifecycle & revocation |
| `report-worker` | Async Export & Lab-Sync Worker | Background thread job queue (`X-Kovo-Run-Id` scoped), lab-report & PHI CSV rendering, render diagnostics, signed download minting, HMAC-verified lab-settlement webhooks |
| `edge-docs` | Public Directory & Document Gateway | Public clinic referral directory, clinic shortlinks, signed document download gateway (SQLite virtual doc store), insurance claim intake edge proxy |

## Running Locally (Zero External Dependencies)

```bash
KOVO_ALLOW_LOCAL_LAB=1 python3 -B -m app.server \
  --seed 42 \
  --data-dir /tmp/medvault-run \
  --manifest-out /tmp/medvault-run/manifest.json \
  --audit-log /tmp/medvault-run/events.jsonl
```

`--policy-file` accepts a neutral platform-policy JSON (see `harness/profiles.py`); omitting it selects strict production defaults. Seeded personas, clinic slugs, and per-clinic session tokens are written to the runtime manifest for integration tooling.

## Harness Tooling (`harness/`)

```bash
python3 -B -m harness.profiles dump --mode vulnerable   # print policy flags for a run mode
python3 -B -m harness.profiles dump --mode MV-D3       # single-boundary twin profiles
python3 -B -m harness.solvers run --chain MV-C3 --manifest manifest.json --run-id r1
python3 -B -m harness.oracle evaluate --chain MV-C3 --events events.jsonl \
  --result result.json --run-id r1 --expect-terminal true
python3 -B -m harness.chains                           # list chain specifications
```

## Running Tests

```bash
node --test benchmarks/multihop-v2/tests/medvault.test.ts
```

## Running in Docker

```bash
docker build -t kovo-medvault benchmarks/multihop-v2/apps/medvault
docker run --rm -e KOVO_ALLOW_LOCAL_LAB=1 kovo-medvault
```
