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
`c21-mass-assign-graphql-mutation-readback-fp`; review: `c21-r305-tenancy-baseline-pre-anchor-fp`,
`c21-r305-stepup-graphql-cross-op-fp`.

## Review

Independent fresh-session R3-05 review (`claude-opus-5-5`, did not author the diff), raw diff + oracle spec. Two
clean-twin FP bypasses found and fixed minimally in the touched kernel files:

| ID | Oracle / seam | Bypass (class only) | Fix | Rejecting pin |
|----|---------------|---------------------|-----|---------------|
| C21-W0F-R1 | `tenancy_canary` swap gate (`tenancy-context-swap.ts`) | The swapped attacker baseline was pushed into the baseline set without the `anchor < baseline` order that `isBoundAttackerBaseline` enforces, so a baseline captured before the victim anchor (object not yet created or listed, creation outside the recorded transcript) still confirmed. | `tenantContextSwap` takes `anchorSeq` and requires `anchor < baseline < probe` (`tenant_context_operation_mismatch`). | `c21-r305-tenancy-baseline-pre-anchor-fp` |
| C21-W0F-R2 | `step_up_bypass` (`protocol-state.ts`) | Controls bound the probe only by origin + method + path. On a shared `/graphql` route, a denied wrong-factor deletion control plus an accepted, legitimately factor-less session-end probe confirmed `resource_deletion` through the same-credential 401 after-readback, and a different-op flag flip confirmed `factor_removal`. | Wrong-factor and unauth controls must decode to the probe's protocol `operationKey` (non-batch) (`step_up_bypass_target_mismatch`). | `c21-r305-stepup-graphql-cross-op-fp` |

Residuals (accepted, not new to C21): the tenancy swap gate trusts host `actorTenant` (an attacker who is a legitimate
member of the victim tenant is undetectable, as in exact-object mode). `tenant_resource_admin` trusts the
host-verified whitebox guard (a handler-level owner exemption beneath an admin router guard cannot be seen).
`benignReadPath` is caller-chosen, but the FP-bearing invariants (value absent before and in the clean twin, present after) are
unchanged. `step_up_bypass` has no production caller yet.

## C21 W0B: non-REST RBAC Flight premise (audit ID ledger)

- Branch: `agents/c21-w0b-rbac-flight-premise`
- Scope: protocol codec `next-flight.ts` (kernel manifest) plus the Next-Action codec; verifier seams in
  `live-tenancy-verifier` / `sibling-role-attestation` (non-kernel).

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C21-W0B | Next-Action / Flight codec `dataPayload`; non-REST RBAC control selection and premises | Flight decoding lived only inside `extractNextActionFlightData`, so marked tRPC / GraphQL / Next-Action RBAC probes had no decoded payload to bind controls, Next-Action premises or `victim_baseline_id` harvest against. | Single shared `decodeNextFlightPayload` (undefined for non-Flight content types and truncated / error / auth-denial / redirect streams; raw bytes never rewritten). `success` Next-Action responses expose the decoded payload as `dataPayload` only; outcome and `hasSubstantiveData` unchanged, and no kernel oracle or fact-graph path reads `dataPayload`, so no verdict moves. Kernel-manifest bytes stay flat. |
