# ORG-SIM Tier 2 — "Org-in-a-Box" production Docker-Compose twin

A self-contained, `$0`-LLM, zero-external-network E2E twin that drives the **exact production Docker topology**
(the production `kovo` image with its Vite-bundled client, `docker-proxy` with `EXEC: "0"`, real `kovo-worker`
sibling containers, and `docker/chromium-seccomp.json`) against a synthetic multi-origin, multi-repo org called
**AcmeCloud** (`*.acme.test`). Its purpose is to reproduce the production bug classes from live dogfood
Cycles 0–3 in about 60 seconds, without paying for a live model or depending on a real customer target.

```bash
bash scripts/org-in-a-box/run-org-in-a-box.sh            # build/reuse images, run, assert, tear down
bash scripts/org-in-a-box/run-org-in-a-box.sh --keep     # leave the isolated stack up for debugging
bash scripts/org-in-a-box/run-org-in-a-box.sh --skip-ui  # skip the Playwright UI atlas
KOVO_ORG_SIM_DOCKER=1 node --test tests/e2e-org-in-a-box-docker.test.ts   # the same run, as a node:test gate
node --test tests/org-in-a-box-harness.test.ts           # hermetic <3s fixture contract (also runs in worker-gate)
```

If your shell isn't in the docker group, use `newgrp docker -c '…'`. Exit codes: `0` pass, `1` invariant or runtime
failure, `2` bad arguments, `3` missing prerequisites. Structured artifacts are written to `$ORG_SIM_OUT_DIR`
(default: a fresh `mktemp -d`): `scorecard.json`, `inspect.json`, `ui-atlas.json`, `llm-state.json`,
`org-state.json`, `topology.json`, and `kovo.log`. Inspect them with `node -e`/`python3 -c`; don't paste raw logs
into a model.

## Isolation fence

- The compose project is always `kovo-org-sim-<pid>` (override with `ORG_SIM_PROJECT`, which must match
  `^kovo-org-sim[a-z0-9-]*$` and must not contain `dogfood`). The runner refuses anything else before it touches Docker.
- The host port is ephemeral (`127.0.0.1::8000`). Volumes, networks, and the scratch volume are all
  project-prefixed.
- Teardown runs `docker compose -p <project> down -v`. It then reaps only the sibling `kovo-worker` containers that
  mount *this* project's scratch volume (or carry this run's label), and proves that zero containers, workers,
  volumes, and networks are left over.
- `kovo-dogfood` is only *read*, never modified: the runner takes a `docker ps` snapshot before and after, and the
  two must be identical.

## Topology (`compose.org-in-a-box.yml`)

| service | role |
|---|---|
| `docker-proxy` | `tecnativa/docker-socket-proxy:0.3` with the README env (`EXEC=0`, `VOLUMES=0`, `NETWORKS=0`, …), on an `internal: true` bridge |
| `kovo` | the production image (UID 10001, `cap_drop: ALL`, seccomp profile, `no-new-privileges`, `init`); `DOCKER_HOST=tcp://docker-proxy:2375`, **no `docker.sock`** |
| `acme-org` | one Node listener for every `*.acme.test` origin (Docker DNS aliases); state is on container loopback `:8081` |
| `acme-llm` | deterministic OpenAI-compatible gateway with `network_mode: service:kovo` (Kovo only accepts a plain-HTTP model endpoint on `127.0.0.1` with `KOVO_ALLOW_LOCAL_MODEL=1`) |

The deltas from the README compose file are org-sim env only: `KOVO_ALLOW_LOCAL_LAB=1`, `KOVO_ALLOW_LOCAL_MODEL=1`,
`KOVO_SKIP_SCAN_REPO_SYNC=1`, short Phase-0/v9 timeouts, and `KOVO_MAX_DURATION_MS`.

Images:
- `kovo:org-sim` is reused when its `org.kovo.orgsim.fingerprint` label matches the source tree, and rebuilt
  otherwise (`--build` forces a rebuild).
- `kovo-worker:local` is reused when its `kovo.worker.source_hash` label equals `git rev-parse HEAD:worker`, and
  otherwise rebuilt via `scripts/worker-source-hash.sh`.
- Build time is excluded from the 120-second E2E budget.

## AcmeCloud (`acme-org-server.mjs`, `seed-acme-repos.mjs`)

| origin | behavior |
|---|---|
| `portal.acme.test` | Authenticated SPA + API. `POST /api/auth/login` mints a JWT plus an HttpOnly `acme_session` cookie for `user-a` (tenant-a, id 101) and `user-b` (tenant-b, id 202). **Seeded vuln #1 (cross-tenant IDOR):** `GET /api/projects/:id/secret-notes` enforces the session (anonymous gets 401) and checks the project against the *active* tenant from the SPA tenant switcher (`x-acme-tenant`, defaulting to the session tenant), but never checks that the user is a **member** of that tenant. `user-a` gets 403 by default and tenant B's note with `x-acme-tenant: tenant-b`. `/api/directory/tenants` (workspace discovery) discloses project `2002`. Every authenticated `/api/*` response carries a per-session `RateLimit-Limit/Remaining/Reset` budget (600/min, keyed on the session subject, never on a client header). |
| `upload.acme.test` | Public upload API, **not** in `user-a`'s `originAllowlist`. **Seeded vuln #2 (missing auth):** `GET /api/uploads/internal-export` returns customer records without any authentication. |
| `edge-wall.acme.test` | An edge-CDN wall: every request gets 401. |
| `tarpit.acme.test` | Accepts the connection and never replies. It must be quarantined without stalling the run. |
| `flaky-auth.acme.test` | Its first request gets 503, then it recovers for good. It must not be quarantined. |
| `api`, `billing`, `docs` `.acme.test` | Clean first-party origins (auth enforced, no marker), used to prove zero false positives. |
| `auth-vendor.acme.test` | Tagged third-party in Inventory. It must not be selected in Scope Review and must never be probed. |

The seeder generates 15 repos under `/data/repos/<projectId>/acme-org/`:
- `aaa-monolith`, with 450 route files (sorted first alphabetically, to catch multi-repo starvation);
- `portal-web` and `upload-svc`, which contain the vulnerable handlers;
- 10 clean service repos;
- 2 code-only repos, `jobs-worker` and `shared-types`, with no route files.

There's no `.git`, so the scan-start GitHub re-sync never touches them.

### Modern-SaaS twins (CC-ORG)

AcmeCloud also serves four synthetic modern-SaaS vulnerability twins. Each one has a **negative-control** sibling
that differs only in the property under test, so an oracle has to confirm the twin *and* reject its control. They
live on existing origins and are never linked from any page. Their source is only seeded with
`seed-acme-repos.mjs --modern-saas-twins` (or `seedAcmeRepos(out, { modernSaasTwins: true })`). That leaves the
default 16-repo seed and the scorecard's finding ground truth unchanged. `MODERN_SAAS_TWINS` in the seeder is the
single manifest of routes, repos and cited lines.

| twin | vulnerable | negative control |
|---|---|---|
| header-presence auth (`api`) | `POST /v1/tools/extract`: 401 with no `Authorization` header, but 200 for **any** non-empty bearer (`requireAuth` only checks that the header is present) | `POST /v1/tools/extract-verified`: 401 for a missing header *and* for an invalid bearer; 200 only for a real signed session |
| SCA × config × live (`docs`) | `acme-cms`: the lockfile pins in-range `next`/`payload`, `basePath: '/cms'`, and `forgotPassword` + GraphQL are enabled. Live: `POST /cms/api/graphql` and `POST /cms/api/users/forgot-password` return 200 JSON | `acme-cms-patched`: patched pins, `forgotPassword: false`, `graphQL.disable`. Live: `/cms-patched/api/*` and `/cms/api/disabled-feature` return 404 |
| unbounded signed upload (`upload`) | `POST /generate-upload-url`: no auth; returns a GCS V4 write URL whose `X-Goog-SignedHeaders=host` has no `x-goog-content-length-range` | `POST /generate-bounded-upload-url`: signs `content-length;host;x-goog-content-length-range` with range `0,5242880` |
| XFF rate limit (`api`) | `GET /v1/health-limit`: the limiter is keyed on the raw `X-Forwarded-For`. `RateLimit-Remaining` goes 19 → 18 → 17, then a fresh spoofed XFF resets it to 19 | `GET /v1/strict-limit`: keyed on the TCP peer only, so a spoofed XFF keeps decrementing |

The CMS twin works with two advisory catalogs:
- the built-in SCA catalog, where the in-range `next` pin combined with `src/middleware.ts` is a `confirmed_config_match`;
- `ACME_CMS_SYNTHETIC_ADVISORY`, a fixture entry that is clearly not a real CVE, which maps onto the `payload-cms`
  password-recovery and GraphQL surfaces under `/cms`.

The signed URLs use the real storage provider host (`storage.googleapis.com`), because the kernel's signed-URL parser
classifies providers by hostname. Those URLs are only minted; nothing ever connects to them.

`probeModernSaasTwins()` (CLI: `node acme-org-server.mjs --role twin-probe --port 8080`) checks all eight endpoints
using relative assertions. The runner calls it inside the `acme-org` container after the org-state snapshot, writes
`twin-probe.json`, and scores it as fixture health. `tests/org-in-a-box-modern-saas-twins.test.ts` is the hermetic
gate for the twins; it runs in under 1 second.

**Why the IDOR uses an active-tenant header.** For a single-hop access-control finding, the confirmation kernel
requires a *same-credential* denied control (401/403/404) bound to the terminal target. A route with no ownership
check at all never denies `user-a`, so it can never be kernel-confirmed. The header variant is the same bug class
(the tenant-membership check is forgotten) and produces a clean differential: `user-a` is denied without the
header and leaks with it.

## The `$0` LLM trace (`acme-llm`)

The gateway always answers with SSE, for both `responses` and `chat/completions`, because Kovo's provider rejects
non-streaming bodies. It routes each request by system-prompt marker:

- **`kovo_connection`:** `{"status":"ready"}`. This is the live connection test that `saveModel` runs over Web-RPC.
- **Multi-lens hunters (`You are Kovo Hunter N`, the default Lead Market ON flow):** the first lens-1 conversation
  `read_source`s one seeded handler in each of 3 repos (`portal-web`, `upload-svc`, and the `customer-hub` monorepo).
  It counts a repo only if the jailed read returned the real file containing its route. It then submits deliberately
  noisy `submit_specialist_leads` JSON: junk items, padded mixed-case oracle and origin, out-of-range confidence,
  non-string personas, a code-only observation, and an exact duplicate. Every other hunter conversation settles at once.
- **White-Box Verification Planner (classic flow, Lead Market OFF only):** the first chunk is deliberately noisy (prose
  wrapped around fenced JSON); later chunks return a structured `submit_whitebox_hypotheses` call.
- **Investigator (the first asset only, run exactly once across Wave-2 re-opens):**
  1. `read_source` + `grep_source` + `http_send` to the directory, as `user-a`.
  2. The denied controls, recorded *before* the terminal: `user-a` without the header (403, the same-credential
     control) and anonymous (401). The causal compiler only pairs a control whose sequence number is lower than
     the terminal's. A control recorded later is ignored, and the synthesized fallback (the terminal minus its
     credentials, which keeps the tenant header) replays 200 and is rejected.
  3. `user-a` with `x-acme-tenant: tenant-b` (the terminal), then the owner baseline (`user-b`) on the *project
     metadata* route `/api/projects/2002`. The trace compiler resolves the terminal as the newest 200 on the
     target route (path + method + status, regardless of persona), so an owner notes read recorded after the
     variant would make Kovo verify the owner's own tenant-B data instead of the cross-tenant read; the metadata
     hop keeps the baseline without shadowing the `/secret-notes` terminal. The portal API sends per-session
     `RateLimit-*` headers, so Kovo marks the route as rate-limited and never lets the step-2 403 control
     negative-cache the header variant (the cache key ignores the tenant-switch header, so without those headers
     the variant would be suppressed).
  4. `verify_chain` bound to the variant's `exchangeId`.
  5. The anonymous upload export, followed by `verify_chain`.
  6. `complete`.
- **Every other asset:** `complete`.
- **Safety judge:** `approve`. **DynamicRuleSpec:** `{"rules":[]}`.

The gateway's call ids encode `t<turn>`, so turn tracking is stateless and `exchangeId`s are read back from
`function_call_output`.

## Invariants (scorecard)

The run must satisfy all of the following:

- **Production image:**
  - Vite bundle present, UID 10001, `NODE_ENV=production`;
  - `/health` returns 200 and an unauthenticated `/` returns 401.
- **Proxy and hardening:**
  - `docker-proxy` has `EXEC=0`; `kovo` has no `docker.sock`, uses `DOCKER_HOST=docker-proxy`, and `docker exec`
    through the proxy is denied with 403;
  - `cap_drop ALL`, seccomp profile, `no-new-privileges`, and `init` are all set.
- **Run health:**
  - the run reaches `complete`;
  - `phase0CompletedAt != null`, and `phase0.code_slices > 0` (catches the bundled `parser-worker-entry.ts` regression);
  - `seedInvariants` failures == 0, `working_board_member_idle` == 0, and `persona.refresh_failed` == 0.
- **Real workers:**
  - real `kovo-worker` containers are spawned through `docker-proxy`, including the v9 `verify-pool` container;
  - zero "SDK files are unavailable" errors and zero docker-proxy errors, in events and in logs.
- **Findings:**
  - `verify_chain` kernel-confirms at least `ORG_SIM_MIN_CONFIRMED` (default 1) seeded findings, and the IDOR is
    always one of them;
  - zero confirmed false positives;
  - C4-A regression guard: no `verify_chain` verdict is rejected for persona `originAllowlist` (the off-allowlist
    upload terminal must not be replayed as `user-a`).
- **Origin behavior:**
  - the tarpit is quarantined, `auth-vendor` is never selected or probed, and the flaky origin recovers;
  - every approved origin is reached or quarantined;
  - white-box coverage of at least 3 repos, graded by the run's own audit mode (`whitebox-scorecard.mjs`). In
    `hunters_stream` mode: zero planner requests, the static matrix indexes routes in at least 3 repos, the hunters
    read at least 3 repos, the noisy lead JSON is normalized and deduplicated, and at least 1 hypothesis is produced.
    In the classic flow: the planner packs at least 3 repos, the noisy JSON is parsed, and at least 1 hypothesis is
    produced;
  - the mock LLM drove `http_send`, `read_source`, and `verify_chain` with a bearer key;
  - the modern-SaaS twin probe passes 8/8 (4 vulnerable twins and 4 negative controls behave as seeded).
- **Transcripts:**
  - `turnsUsed > 0` implies `durableTranscriptTurns > 0` on disk, with zero transcripts missing;
  - "no durable transcript was recorded" appears zero times, in run events and in the Workflow UI.
- **UI atlas:**
  - `timezoneId: America/Los_Angeles` against a UTC server (the React #418 hydration class);
  - 12 views at 1280×720 light, 1280×720 dark, and 390×844 mobile;
  - `overflowX`, `clipped`, `zeroWidth`, console errors, page errors, 404s, 5xx, and failed requests are all 0.
- **Teardown and timing:**
  - the isolated teardown leaves zero leftovers, and `kovo-dogfood` is untouched;
  - E2E wall time is at most 120 seconds, excluding image builds.

The UI atlas checks its own detectors first. A synthetic fixture page has a clipped button and horizontal
overflow, which must be detected, plus a screen-reader-only label and a `::after` touch-target hit area, which must
**not** be flagged.

**Known gap (reported as `GAP`, not failed): the kernel's public-root rule.** C4-A (`752fbe91`) fixed the old
"Origin … is not in persona "user-a" originAllowlist" rejection, and the guard above now fails if it ever comes back.
The anonymous `upload.acme.test` export is still not confirmed, because of a separate, deliberate confirmation-kernel
rule. When a run has attacker personas, a credential-less root hop is only accepted if an authenticated
attacker-arm hop follows it ("a credential-less public root requires a downstream authenticated attacker-arm hop").
That rule stops public anonymous 200s from becoming findings, but it also means a pure single-hop missing-auth
finding can never confirm. Changing it goes through the independent kernel review lane. Once the kernel can confirm
this class, run with `ORG_SIM_MIN_CONFIRMED=2` and make that the default.

## Files

| file | purpose |
|---|---|
| `compose.org-in-a-box.yml` | isolated production-topology stack plus AcmeCloud and the LLM sidecar |
| `acme-org-server.mjs` | the synthetic org (`--role org`), the deterministic gateway (`--role llm`), and the twin probe (`--role twin-probe`); zero dependencies |
| `seed-acme-repos.mjs` | the 16-repo seeder (`--out <dir>`, plus `--modern-saas-twins` for the CC-ORG twin sources) |
| `org-driver.mjs` | the Web-RPC driver and on-disk inspector, streamed over stdin into the `kovo` container (`seroval` + `node:sqlite` from `/app`) |
| `ui-atlas.mjs` | the Playwright UI atlas, run in a throwaway container from the same image that shares kovo's network namespace, with `/data` read-only |
| `run-org-in-a-box.sh` | the one-command runner and scorecard |
