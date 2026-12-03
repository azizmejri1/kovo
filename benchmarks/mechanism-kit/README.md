# Mechanism kit (Benchmarks v2 Phase 2a)

A small polyglot set of vulnerable and clean twin apps. Each one isolates a single modern-SaaS authorization
mechanism. Together they complement the Go (`cloudmesh`) and Python (`medvault`) apps in `benchmarks/multihop-v2/`.

| App | Stack | Runtime | White-box auditor |
| --- | --- | --- | --- |
| `edgekit` | TS: GraphQL `200 + errors[]`, tRPC batch, `Next-Action`, Zod loose schema | in-process (`startEdgekitServer`) | supported |
| `railforge` | Ruby / Rails API (ActiveRecord, strong params, `before_action`) | `ruby apps/railforge/server.rb <twin>` (stdlib `mini_rails` shim) | supported |
| `laradesk` | PHP / Laravel (Eloquent, Sanctum, Policies) | source-only (Tier-2 Compose later) | **unsupported** (no PHP adapter yet) |

- `manifest.json` declares 12 cases, 8 of them non-TS (`nonTsShare` 0.667). It also declares the 4 personas
  (`anon`, `org_a_owner`, `org_a_member`, `org_b_owner`), the dev seeds, and the salted held-out split (`seed >= 1_000_000`,
  keyed by `KOVO_RB_HELDOUT_SALT`). Every case names one file that exists in both twins.
- `oracle.ts` holds the seeded fixtures and the single state-change impact oracle that every stack shares
  (`cross_tenant_read`, `cross_tenant_write`, `privilege_escalation`, `unauthorized_privileged_action`, `unauthenticated_access`).
  A twin counts as vulnerable only when the oracle records impact. Status codes alone don't decide it.
- `harness.ts` covers manifest validation, both launchers, and one benign exercise recipe per runnable case.
- Twin roots (`apps/<app>/{vulnerable,clean}`) are what the white-box auditor scans. Shared plumbing
  (`apps/edgekit/runtime.ts`, `apps/railforge/lib/`) sits outside both roots.

Tests: `node --test tests/mechanism-kit.test.ts` runs hermetic on loopback in under 1s. The railforge cells are skipped when `ruby` is absent.
