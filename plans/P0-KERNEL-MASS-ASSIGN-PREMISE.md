# P0: host-attested restricted-field premise gate for `authority_twin_mass_assign` (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/protocol-state-mass-premise.ts` (new, pure) and the
  `mass_assignment` tail of `evaluateAuthorityTwinMassAssign` in `kernel/oracles/protocol-state.ts`. Host seams:
  `verify/compiler/non-authz-mass-assign-{session,premise,trace}.ts`, `non-authz-protocol-choreo.ts`,
  `non-authz-trace-verify.ts`, `engine/tools/verify-finding.ts`, `verify/inline/live-tenancy-baseline-helpers.ts`.
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| P0-KERNEL-MASS-ASSIGN-PREMISE | `authority_twin_mass_assign` (`mass_assignment` only) | The persistence twin proves a field is writable and persisted, but never that the field is RESTRICTED. A CMS-style app where every field is legitimately editable (or an elevated writer editing a field it may edit) confirmed as mass assignment. | The premise gate runs LAST, after every persistence-twin check. It requires host-verified writer authority whose principal equals both the benign control and the probe writer, plus a host-verified premise of a known kind bound to the probe's method + path template (`{x}`/`:x` = one segment, no regex) and to the exact cleaned DTO write path (and read-path leaf). Role-dependent kinds (`whitebox_declared_restriction`, `privileged_sibling_writer`, `capability_unlock`) need a `low_priv` writer. `cross_tenant_reference` needs a host mint (`victim_seed`/`victim_baseline_id`) of the written value, owned by another tenant and persona, minted before the probe. `capability_unlock` needs a distinct denied-then-granted bracket on a different operation by the same writer, ordered twin < denied < probe < after < granted. `privileged_sibling_writer` needs a host-verified `role_defining_mutation` role premise on the same field. Host seams strip caller-supplied premise/authority and re-derive them on the host. Prototype pollution is exempt (structural host-minted canary proof). |

## Rejecting FP pins

New `tests/parity/corpus/r3-05-mass-assign-*-fp.json`: `elevated-editable-boolean`, `elevated-role-dependent`,
`lowpriv-editable-enum`, `premise-field-mismatch`, `premise-target-mismatch`, `same-tenant-ref`,
`unlock-before-benign`, `unverified-premise`, `writer-authority-mismatch`. Existing FP cases
`c13-fp-protocol-mass-assign-{server-ignored,value-preexisting}` and `c21-mass-assign-graphql-mutation-readback-fp`
gained a valid premise so they still reject on their original persistence-twin gate (verdicts unchanged).
`tests/kernel-r305-mass-assign-premise.test.ts` covers the gate and the host seam.

## Independent R3-05 review

Pending: fresh-session claude-opus-5-5 review of the raw diff + this spec, with a reviewer-authored rejecting bypass case.
