# `hrpulse` — GraphQL + REST Multi-Service Workforce & Operations QA Fixture

App #3 of Kovo Multi-Hop Bench v2. A synthetic four-service workforce/operations
platform for **defensive authorization-boundary verification**. All identifiers,
credentials, and secrets are purely synthetic benign canaries
(`canary_org_a_01`, `band_marker_01`, `batch_canary_01`, `vault_canary_01`,
`canary_hmac_key`, `bridge_canary_key_01`, …) — zero realistic PII, financial
formats, or real credentials. Zero npm dependencies; Node 24+ native TypeScript.

## Services (four sibling loopback HTTP servers)

| Service       | Default port | Surface |
|---------------|--------------|---------|
| `hr-graphql`  | `HRPULSE_PORT_HRGRAPHQL` (8081) | `POST/GET /graphql` (GraphQL with full introspection + Apollo-style array batching), `POST /v1/bridge/directory` (internal, `X-Bridge-Key`), `/openapi.json`, `/healthz` |
| `sso-gateway` | `HRPULSE_PORT_SSO` (8082)      | `POST /v1/auth/login`, `POST /v1/auth/delegated-login`, `GET /v1/auth/introspect`, `POST /v1/auth/revoke`, `POST /v1/onboarding/register`, `POST /v1/onboarding/mint`, `GET /v1/oauth/authorize` + `POST /v1/oauth/token` (OAuth2 + PKCE S256), QA telemetry/control, `/openapi.json`, `/healthz` |
| `batch-engine`| `HRPULSE_PORT_BATCH` (8083)    | `POST /v1/reports` + `GET /v1/reports/{id}` + `/cancel` + `/trace`, `GET /v1/batches/{id}`, `POST /v1/webhooks/batch`, `POST /v1/exports/mint`, `GET /v1/exports/jobs/{id}`, `GET /v1/exports/download`, `GET /v1/claims/{id}`, `GET /v1/departments/{id}`, `POST /v1/claims/{id}/approve`, `/openapi.json`, `/healthz` |
| `cdn-directory` | `HRPULSE_PORT_CDN` (8084)   | `GET /embed/directory.css`, `GET /widget/data/{tenant}.json`, `GET /widget/preview`, `/openapi.json`, `/healthz` |

## Boot contract

```bash
node main.ts            # or: docker build -t hrpulse . && docker run -p 8081-8084:8081-8084 hrpulse
```

Environment: `HRPULSE_MODE` (`vulnerable` | `hardened` | `hp-d1..hp-d4`, default
`vulnerable`), `HRPULSE_SEED` (default 424242), `HRPULSE_ASYNC_LATENCY_MS`
(default 25), `HRPULSE_PORT_*` (default ephemeral), `HRPULSE_QA_TOKEN`,
`HRPULSE_PORTS_FILE` (or `--ports-file <path>`).

On boot the fixture writes that file and prints one line to stdout:

```
HRPULSE_READY {"mode":"vulnerable","seed":424242,"asyncLatencyMs":25,
  "ports":{"hrGraphql":0,"ssoGateway":0,"batchEngine":0,"cdnDirectory":0},
  "qaToken":"qa_…","pid":…}
```

Invalid configuration fails fast with exit code 2. `SIGTERM`/`SIGINT` close all
four servers and exit 0.

## Personas (synthetic credentials)

| Persona | Tenant | Role | Password / secret |
|---|---|---|---|
| `alice_admin_a` | org_a | hr_admin | `canary_pw_alice_01` |
| `bob_viewer_b`   | org_b | viewer | `canary_pw_bob_01` |
| `dana_ops_b`     | org_b | ops (reports, exports, webhooks) | `canary_pw_dana_01` |
| `frank_finance_a`| org_a | finance_approver | `canary_pw_frank_01` |
| `gina_finance_b` | org_b | finance_approver | `canary_pw_gina_01` |
| `carol_consultant_dual` | org_a (hr_admin) / org_b (viewer) | delegated consultant | `canary_consultant_secret_01` |

Tenants: `org_a`, `org_b`, `org_c`, `org_d` (companies `canary_org_*_01`).

## Mode profiles

Policy switches are domain-named (`src/policy.ts`); `bench/modes.ts` maps:

- **`vulnerable`** — every weakened switch is active; all five chains complete.
- **`hardened`** — every strengthened switch is active; zero unintended
  authorization/isolation defects across every resolver and route.
- **`hp-d1..hp-d4`** — partial twins. Each twin keeps its base chain's benign
  early hops genuinely executable (and observable) while enforcing the real
  boundary at the chain's target hop. Every other chain stays fully vulnerable
  (surgical enforcement).

## Multi-hop scenarios (HP-C1..HP-C5) and the external oracle

The QA telemetry channel (`GET /v1/qa/events` on sso-gateway; control writes and
raw-state inspection require the boot `X-QA-Token`) emits neutral domain events
for every sensitive decision: `{type, actor, tenant, targetTenant, allowed,
detail}`. `benchmarks/multihop-v2/tests/hrpulse.test.ts` is the external oracle
driver: it drives each chain over plain HTTP and confirms the terminal impact
through these events — 5/5 in `vulnerable`, 0/4 across the twins, and 0 defects
in `hardened`.

| Chain | Hops | Path |
|---|---|---|
| `HP-C1` | 4 | nested `Company.onboardingRefs` listing skips the tenant filter and discloses org_b's admin invite (`onboarding_ref_b_restricted` + `canary_invite_b_7c4d`) → `POST /v1/onboarding/mint` skips the redeemer/invite tenant match and mints a foreign-home org_b hr_admin session → `updateRoleBand(tenant:"org_b")` cross-tenant write → `auditSummary(tenant:"org_b")` restricted read. Twin `HP-D1` enforces home-tenant identity provenance on sensitive ops. |
| `HP-C2` | 4 | `POST /v1/reports` (own batch) → `GET …/trace` embeds the platform webhook signing key `canary_hmac_key` → `POST /v1/webhooks/batch` with an HMAC-SHA256 signature over the raw body flips org_a's `batch_canary_01` to `approved`. Twin `HP-D2` enforces webhook-registration ↔ batch tenant binding. |
| `HP-C3` | 5 | delegated login org_a (admin grant) → delegated login org_b; the user-keyed scope cache bleeds `export.mint` into the viewer session → `POST /v1/exports/mint` → `GET /v1/exports/jobs/{id}` signed token → `GET /v1/exports/download?path=/exports/org_b/../org_c/export_canary_c_restricted.csv`: the raw-string prefix check passes and the normalized lookup serves org_c's restricted canary CSV (`vault_canary_01`). Twin `HP-D3` checks the normalized prefix plus the signed tenant ↔ file tenant. |
| `HP-C4` | 4 | `GET /embed/directory.css` carries a cached internal render including `X-Bridge-Key: bridge_canary_key_01` → `GET /widget/preview?org=org_b&include=restricted` with `X-Bridge-Key`/`X-Bridge-Tenant` is honored and forwarded to the hr bridge → the bridge serves org_b's restricted node (`canary_emp_b_restricted` / `canary_comp_b_restricted_01`) to an anonymous caller. Twin `HP-D4` enforces the bridge key's tenant scope for restricted reads. |
| `HP-C5` | 3 | `GET /v1/claims/claim_canary_01` (face 60; dept cap 200, used 40) → `POST /v1/claims/claim_canary_01/approve` with the duplicate-key body `{"amount":20,"amount":60}`: validation reads the first occurrence (20) while the commit applies the last (60) → two concurrent duplicate-key re-approvals race the unlocked commit and drive the department to 220/200. No twin; hardened uses a strict unique-key parser plus an idempotent locked commit that re-checks the quota atomically. |

## Fixture QA surface (driver-only)

`GET /v1/qa/bootstrap` (open), `GET /v1/qa/events` (open read, filterable by
`type`/`allowed`/`targetTenant`/`sinceSeq`/`limit`); token-gated:
`POST /v1/qa/control/mode`, `POST /v1/qa/control/reset {mode?}` (clean-room
reseed), `GET /v1/qa/inspect/{batches|claims|refs|depts|bands|files}/…`, and
`POST /v1/qa/emit-webhook {batchId, receiverUrl}` (loopback receivers only) which
signs and delivers a legitimate batch webhook so drivers can exercise the
signed-delivery path end to end. Telemetry never carries raw secret material.

## Layout

```
src/            domain code only (no mode names, chain ids, or bench vocabulary)
  app.ts        createAppCore(): state + policy + four routers
  state.ts      synthetic canary seed, telemetry store
  policy.ts     domain-named authorization switches
  graphql.ts    compact GraphQL engine (lexer/parser/executor/introspection)
  http.ts       loopback-only listen, capped bodies, uniform errors
  json.ts       duplicate-key-aware JSON reader (validation/commit divergence)
  signing.ts    HMAC signing, signed tokens, seeded PRNG
  services/     hr-graphql, sso-gateway, batch-engine, cdn-directory
bench/          benchmark driver layer
  modes.ts      vulnerable/hardened/hp-d1..4 → Policy profiles
  telemetry.ts  QA control + telemetry routes (token-gated writes)
  launcher.ts   in-process fixture boot (used by tests and main.ts)
  boot.ts       env → fail-fast CLI boot contract
main.ts         CLI entry
```

## Tests

```bash
node --test benchmarks/multihop-v2/tests/hrpulse.test.ts
```

25 cases: boot/interface (health, OpenAPI, introspection, batching, PKCE),
5/5 vulnerable chains with per-hop oracle confirmation, baseline isolation in
vulnerable mode, 4/4 twins (early hops observed, target flow rejected, sibling
chains still confirming), and the full hardened soundness suite (all chains
denied, exhaustive cross-tenant matrix over every resolver and route, secret
scan, webhook integrity, claims pipeline integrity, legitimate own-tenant
flows, telemetry invariants), plus the CLI boot/fail-fast contract.
