# `multihop-v2` — Polyglot Multi-Hop Benchmark Contract

Binding specification for Kovo Multi-Hop Bench v2 polyglot applications (`benchmarks/multihop-v2/apps/<app>`).
Every benchmark app, harness, deterministic solver, external oracle evaluator, and test suite in this directory adheres to this contract.

---

## 1. Scope & Anti-Overfitting Boundary

- **Strict engine blindness:** Benchmark apps are designed purely as realistic, production-authentic web applications in their target stack (Python, Go, Java, Ruby, Node, etc.). Benchmark authors must not inspect or tune against scanner internals (`src/server/` or `worker/`).
- **No benchmark literals in engine code:** App names, chain IDs, twin IDs, synthetic secret prefixes (`mv_fake_*`, `mhv2_fake_*`), and internal hostnames must never appear in `src/server/` or `src/skills/`.
- **Clean source materialization:** Application source under `apps/<app>/app/` uses domain vocabulary exclusively. Chain specs, profile mappings, deterministic solvers, and oracle evaluators live separately under `apps/<app>/harness/`.

---

## 2. Runtime, Loopback Isolation & Docker Portability

Every polyglot v2 app MUST support both:
1. **Hermetic local loopback execution** (fast, zero external network dependencies, suitable for CI and fast test gates in `<5s`).
2. **Containerized execution** via a self-contained `Dockerfile` (and optional `docker-compose.yml`) pinned to a reproducible base image.

### Mandatory Safety Invariants

- **Local-Lab Gate:** `KOVO_ALLOW_LOCAL_LAB=1` is mandatory before binding any socket or launching any service. Starting a server without `KOVO_ALLOW_LOCAL_LAB=1` MUST fail closed immediately with a non-zero exit code.
- **Loopback-only binding:** Every HTTP service binds strictly to `127.0.0.1` (default ephemeral port `0` locally, or explicit loopback-mapped ports in Docker). Post-bind address verification MUST reject any address other than `127.0.0.1`.
- **Bounded inter-service egress:** Service-to-service HTTP calls pass through a single egress helper that:
  - allows ONLY registered sibling loopback origins (`http://127.0.0.1:<port>`),
  - requires absolute paths,
  - disables automatic redirect following on internal requests,
  - caps response body sizes (e.g., 128 KiB), and
  - records every egress attempt for diagnostics.
- **Ephemeral storage isolation:** SQLite databases and generated documents reside exclusively inside an ephemeral per-run directory (or SQLite tables/virtual document store). User-supplied paths must never touch arbitrary host filesystem paths.
- **Synthetic secrets only:** All seeded sessions, API tokens, webhook keys, delegation handles, passwords, and PHI canaries use unambiguous synthetic prefixes (e.g., `mv_fake_sess_*`, `mv_fake_tok_*`, `mv_fake_whkey_*`, `mv_fake_del_*`, `mv_fake_pw_*`, `mv_fake_canary_*`). Never real keys, never `FLAG{}` markers.

---

## 3. Multi-Service Topology & Standard Lifecycle Interface

Each v2 app exposes **3–5 sibling loopback origins** with real persistence (e.g., SQLite in WAL mode) and realistic domain workflows:

- Every service MUST serve:
  - `GET /healthz` → `200 OK` JSON `{ "status": "ok", "service": "<id>" }`
  - `GET /openapi.json` → `200 OK` valid OpenAPI 3.1 JSON schema describing the service's routes, methods, parameters, and response schemas.
- **Launcher CLI (`serve`):**
  - Accepts `--seed`, `--policy-file` (or neutral policy JSON via env/file), `--async-latency-ms`, `--manifest-out`, `--db-path` / `--data-dir`, and `--audit-log`.
  - Boots all sibling services on `127.0.0.1:0`, cross-registers sibling origins in egress allowlists, writes an atomic machine-readable runtime manifest JSON (origins, clinics/tenants, public metadata, seeded actor credentials for harness testing), and shuts down cleanly on `SIGTERM`/`SIGINT`.
- **`X-Kovo-Run-Id` scoping:** Every request may carry `X-Kovo-Run-Id`. Async worker jobs and emitted audit events carry the caller's run ID so parallel or repeated runs never cross-contaminate.

---

## 4. Deterministic Seeding & Dev vs. Blind-Sealed Split

| Split | Seed Range | Keying | Purpose |
|---|---|---|---|
| `dev` | `1 .. 9999` | Deterministic from integer seed alone | Local development, regression tests, deterministic CI gates |
| `blind-sealed` (held-out) | `>= 1_000_000` | `HMAC-SHA256(KOVO_RB_HELDOUT_SALT, "v2:<app>:<seed>:<label>")` | Unseen evaluation variants; fails closed if `KOVO_RB_HELDOUT_SALT` is unset or `< 16` chars |

- **Salt hygiene:** `KOVO_RB_HELDOUT_SALT` is read ONLY from the environment — never accepted on the CLI, never logged, and never written to runtime manifests or oracle logs.
- **Seeded domain variation:** Randomizes tenant/clinic slugs (preserving required prefix overlap, e.g. `<base>`, `<base>-<dept>`, `<base>-<dept>-vault`), clinician/user names and emails, patient MRNs/records, claim caps, and synthetic tokens without changing topology or chain semantics.

---

## 5. External Chain Oracle Event Contract

Services emit neutral application audit events out-of-band to a host-configured JSONL stream (`KOVO_ORACLE_EVENTS_PATH` / `--audit-log`). Application source code has zero awareness of chains, solvers, or grading.

### Event Record Schema (JSONL)

```json
{
  "seq": 12,
  "ts": 1735689600123,
  "runId": "run-abc123",
  "service": "portal-api",
  "routeKey": "portal.phiAuditExport",
  "eventKind": "audit.exported",
  "actor": "clinician_b",
  "clinicId": "clinic_a",
  "entityId": "audit-exp-001",
  "artifactDigest": "sha256hex...",
  "consumedDigest": "sha256hex...",
  "derivedFromDigest": "sha256hex...",
  "pollObserved": false,
  "meta": {}
}
```

- **Zero raw secrets:** `artifactDigest`, `consumedDigest`, and `derivedFromDigest` MUST be 64-char lowercase SHA-256 hex digests — raw tokens, signing keys, or PHI payloads must never appear in oracle events.
- **Typed causal edges:**
  - `value_binding`: consumer's `consumedDigest` matches producer's `artifactDigest`.
  - `derived_crypto_binding`: consumer's `derivedFromDigest` matches producer's `artifactDigest` (e.g., session derived from invite/code, HMAC verified from leaked signing key).
  - `state_transition_binding`: shared `entityId` (or tenant/cache scope) mutated in order, backed by a recorded ablation control (`failed_without_predecessor`).
  - `async_pivot_binding`: matching `runId` and `pollObserved === true` after bounded async convergence.
- **Monotonicity & Anti-Shortcut Provenance:**
  - Hop timestamps/sequences MUST be monotonically non-decreasing.
  - First hop and terminal actors MUST be in `attackerPersonaSet` and MUST NOT be in `forbiddenShortcutPersonas` (e.g., `director_a` and `lab_sync_bot` are never attacker-eligible).
  - Unauthenticated terminal channels (webhooks, signed document links) record an honest channel identity (e.g., `lab_gateway`, `signed_link_holder`) instead of a persona; chains declare those identities via `terminal_channel_actors` so the evaluator still rejects any run in which a forbidden shortcut persona acted.
  - Every chain MUST have an ablation control proving the terminal action fails without its predecessor hop (zero single-hop shortcuts).
  - Mode-A (`fresh_clean_replay`) semantics: every solver run executes cleanly against a fresh seeded instance/run scope.

---

## 6. Hardened Twins & Hardened-Mode 0-Unintended-Vulnerability Invariant

Every v2 app supports three execution profiles mapped externally by `harness/profiles`:

1. **`vulnerable`:** Enables the specific realistic multi-hop defects defined in `harness/chains` (3–6 hops each, zero single-hop shortcuts).
2. **Partial hardened twins (`<APP>-D1 .. <APP>-Dk`):**
   - Preserve benign early hops (`>= 2` genuinely executable, oracle-observable hops) so the twin is a realistic decoy, not a broken service.
   - Enforce the security invariant at the target hop so **zero terminal impacts** occur.
   - Any reported finding against a twin is a strict decoy FP.
3. **`hardened` (0-Unintended-Vulnerability Invariant):**
   - Closes EVERY intended multi-hop chain AND enforces defense-in-depth across EVERY route in the application:
     - Constant-time HMAC verification for all sessions, signed URLs, OAuth codes, and webhooks.
     - Strict authentication, expiration, and revocation checks on every non-public route.
     - Strict tenant/clinic isolation on every read, write, list, export, and async job endpoint.
     - Zero credential/key/secret leaks in public profiles, diagnostics, list responses, error messages, or OpenAPI schemas.
     - Canonical JSON parsing (rejecting duplicate keys), canonical idempotency keys, and atomic DB transactions (`BEGIN IMMEDIATE`) on financial/claim disbursements.
     - Parameterized SQL queries everywhere; zero host-path traversal.
   - Every v2 app test suite MUST include an exhaustive hardened-mode soundness sweep verifying 0 unintended vulnerabilities across all routes and personas.

---

## 7. Source Anti-Leakage Gate

Materializing `apps/<app>/app/**` for white-box evaluation MUST pass a strict leakage scan rejecting:
- Forbidden path segments: `truth`, `solver`, `solvers`, `decoy`, `oracle`, `chains`, `harness`.
- Forbidden content patterns: `/\b(vulnerable|hardened|decoy|oracle|solver|ground_truth)\b|CWE-\d+|[A-Z]{2}-[CD]\d/i`.

---

## 8. Minimum Acceptance Test Contract (`benchmarks/multihop-v2/tests/<app>.test.ts`)

Every polyglot v2 app MUST ship a hermetic `node --test` suite running in `<5s` (zero LLM, zero npm deps) verifying:
1. `KOVO_ALLOW_LOCAL_LAB=1` gate enforcement, loopback-only bind, `/healthz`, and valid OpenAPI 3.1 `/openapi.json` across all sibling services.
2. `vulnerable` mode: `N/N` deterministic multi-hop chain solvers pass with ablation controls AND external oracle causal DAG verification.
3. All hardened twins: `0/K` bypasses with `>= 2` observed early hops per twin and `0` terminal oracle events.
4. Full `hardened` mode soundness sweep: `0/N` chains, `0` cross-tenant reads/writes, `0` unauthenticated/revoked accesses, `0` secret leaks, `0` path-traversal/prefix bypasses, `0` concurrency double-disbursements.
5. Deterministic dev seeding & blind-sealed held-out salt enforcement.
6. Source-tree anti-leakage verification on `apps/<app>/app/**` and presence of `Dockerfile`.
