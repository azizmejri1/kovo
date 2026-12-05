# C21 W0F: tenant-context swapped baseline, decoded mass-assign readbacks, step_up_bypass, tenant_resource_admin (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/c21-w0f-kernel-r305`
- Scope: confirmation-kernel `kernel/oracles/tenancy-canary.ts` (+ new `tenancy-context-swap.ts`),
  `kernel/oracles/protocol-state.ts` (+ helpers oracle-id union), `kernel/oracles/intra-tenant-rbac.ts` (+ helpers),
  `kernel/index.ts`; reject codes classified in `verify/leads/reject-lattice.ts` / `refuted-reject-codes.ts`.
- Framing: defensive verification-kernel QA. Every capability keeps rejecting clean twins (`0` FP), pinned in
  `tests/kernel-context-swap-stepup-tenant-admin.test.ts` and `tests/parity/corpus/c21-*.json` (`c21Pins`).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C21-W0F | `tenancy_canary` `victim_baseline_id`; `authority_twin_mass_assign`; new `step_up_bypass`; `intra_tenant_rbac` lattice | Tenant-header / tenant-arg swapped collection disclosures, Flight (`text/x-component`) leaves, tRPC / GraphQL query readbacks, factor-less step-up effects and member writes to admin-guarded shared tenant resources were unconfirmable. | Swap gate: same op / route / origin / attacker persona, only tenant-context header or arg leaves differ (attacker -> victim), baseline 2xx omits the object and no attacker own-context read lists it, anon replay of the exact victim context denied and leak-free, non-reflected attribution. Readbacks: decoded non-batch read ops only, same op + args, all 5 custody invariants. Step-up: factor active before, explicit wrong-factor denial (not 404/5xx), anon auth-denied, persisted removal / deletion, strict order, zero intervening mutations. `tenant_resource_admin`: admin+ guard on the probe's resource route (sibling or router prefix), non-self subject, marker readback bound to that subject. |

## Rejecting FP pins

`c21-tenancy-baseline-public-list-fp`, `c21-tenancy-baseline-no-context-diff-fp`, `c21-tenancy-baseline-anon-200-fp`,
`c21-stepup-no-mfa-active-fp`, `c21-stepup-wrong-factor-not-denied-fp`, `c21-stepup-not-persisted-fp`,
`c21-rbac-tenant-admin-self-pref-fp`, `c21-rbac-tenant-admin-no-sibling-guard-fp`,
`c21-mass-assign-graphql-mutation-readback-fp`.

## Review

Pending the R3-05 independent fresh-session review lane (`Reviewed-by:` + reviewer-authored bypass case).
