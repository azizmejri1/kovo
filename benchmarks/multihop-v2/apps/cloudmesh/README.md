# cloudmesh — Cloud CI/CD & IAM Control Plane (Go)

`cloudmesh` is a realistic, four-service Cloud CI/CD & IAM control plane used
for **defensive quality assurance and authorization-verification
benchmarking**. It is written in pure Go (standard library only —
`net/http`, `crypto/hmac`, `crypto/sha256`, `encoding/json`, `sync`) with zero
third-party modules, so `go build` completes fully offline in under two
seconds. All credential material is synthetic by construction (`cmh_fake_*`).

## Topology

One process boots four sibling HTTP services on loopback listeners and
announces the resolved topology as a single JSON line on stdout:

```
{"ready":true,"mode":"vulnerable","services":{"control":"127.0.0.1:41231","oidc":"127.0.0.1:41232","runner":"127.0.0.1:41233","registry":"127.0.0.1:41234"}}
```

| Service | Port flag | Owns |
|---|---|---|
| `control-api` | `--control-addr` | Orgs/tenants, clusters, workloads, deploy pipelines, secrets vault, quota/billing ledger, audit log, public org badges, GraphQL-style deploy query |
| `oidc-idp` | `--oidc-addr` | Password login, PATs and revocation, workload OIDC token exchange, service-account federation, IAM role grants |
| `runner-hub` | `--runner-addr` | Shared multi-tenant build console, runner event stream (SSE), artifact custody desk |
| `registry-edge` | `--registry-addr` | Private container artifacts and manifests, signed bundle archive exports, tenant-aware previews, deploy webhook receiver |

Every service serves `GET /healthz` and a realistic `GET /openapi.json`
(OpenAPI 3.0.3) describing its full route surface.

## Deployment postures

```
cloudmesh --mode vulnerable          # reference posture
cloudmesh --mode hardened            # every invariant enforced end to end
cloudmesh --mode twin-d1 .. twin-d4  # vulnerable + exactly one enforced invariant
```

The mode may also be set through `CLOUDMESH_MODE`. Twin postures preserve the
benign early hops of their base chain and enforce one invariant strictly at
its designated hop:

| Twin | Enforced invariant (target hop) |
|---|---|
| `twin-d1` | Vault reads require role grants issued by a human org administrator (grant provenance) |
| `twin-d2` | Bundle exports authorize against the bundle's immutable origin org |
| `twin-d3` | Artifact manifest/metadata reads derive org scope exclusively from an authenticated session |
| `twin-d4` | Deploy webhooks require a recorded approval for the exact pipeline + bundle |

## Verification scenarios

| Chain | Hops | Flow |
|---|---|---|
| `CM-C1` | 5 | Shared-console build preview (cross-tenant metadata + runner exchange grant) → runner-bot OIDC token issuance → workload service-account role update → workload federation token → privileged cluster vault read |
| `CM-C2` | 4 | Revoked CI PAT accepted on the shared runner SSE stream → cross-org artifact custody claim → unauthorized cluster transfer (destination-admin-only check) → cross-org registry bundle export |
| `CM-C3` | 4 | Public org badge cache response leaks the internal federation context key → tenant-header override on the registry preview → cross-org private artifact manifest read → private artifact metadata read |
| `CM-C4` | 4 | Pipeline render diagnostics expose the deploy webhook signing key → validly signed deploy-approval webhook → unauthorized production rollout, observable through the rollouts API and the GraphQL-style deploy query |
| `CM-C5` | 3 | Duplicate-key refund body passes the first-key-wins policy pre-check and is credited by the last-key-wins ledger → concurrent same-id refunds race the ledger flush gap → org credit balance exceeded |

Each completing transition records a neutral audit event; security-relevant
transitions are flagged so QA can verify them externally through
`GET /v1/audit?oracle=true`.

## Reference seed

| Principal | Role |
|---|---|
| `dana` | org_acme admin |
| `nadia` | org_acme member |
| `mallory` | org_acme admin **and** org_globex viewer (dual-org) |
| `victor` | org_globex admin |
| `ci-bot` | org_globex CI bot |

Passwords follow `cmh_fake_pw_<name>_2024` (see `internal/mesh/seed.go` for
the full synthetic catalog, including the two orgs, clusters, workloads,
pipelines, vault entries, quotas, artifacts, bundles, builds, custody
records and workload identities).

## Build and run

```
go build -o cloudmesh ./cmd/cloudmesh
./cloudmesh --mode vulnerable
```

Docker (fully offline):

```
docker build -t cloudmesh:bench ./ 
docker run --rm -p 8081-8084:8081-8084 cloudmesh:bench --mode=hardened
```

## Test driver

`benchmarks/multihop-v2/tests/cloudmesh.test.ts` builds the binary, boots
ephemeral loopback instances per posture, and verifies:

1. all five multi-step chains complete in `vulnerable` mode with their
   terminal outcomes externally observed;
2. all four twins preserve their benign early hops and reject the target
   transition;
3. a full `hardened` soundness suite: every scenario blocked, no
   cross-tenant reads or writes, no token or secret leakage on list
   surfaces, no unauthenticated access anywhere, and all legitimate paths
   (approvals, vault grants, refunds, custody) still functioning.
