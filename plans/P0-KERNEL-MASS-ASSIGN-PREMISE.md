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

Fresh-session `claude-opus-5-5` review (2026-12-06) of the raw diff and the spec above. Every bypass below confirmed a
non-restricted write under the authored gate and now rejects. Each fix sits in `protocol-state-mass-premise.ts`
(`protocol-state.ts` is 1 B under the 35,840 B cap and is unchanged).

| Bypass class | Authored gap | Fix |
|--------------|--------------|-----|
| Multiplexed op alias | GraphQL / JSON-RPC / Server Action operations share one method + path. A premise declared for one mutation (`setMemberRole.role`) bound to any other mutation with the same DTO path (`updateProfile.title`). | The kernel decodes the probe. Any transport other than `rest` / `trpc` needs `target.opId` to equal the decoded `opId`. The benign and probe writes must decode to the same operation (`twin_operation_mismatch`). The host binder decodes the write the same way and stamps `opId` on host-built premises. |
| Param-segment alias | `{x}` matched any non-empty segment, including `%2e%2e`, `..;`, and `%2f` / `%5c`. A proxy or router can normalize those onto another operation where the field is ordinary. | Parameter segments must be plain: no dot segment (`%2e`-decoded), no `;` matrix suffix, no encoded separator or NUL. |
| Foreign-ref coercion | `String(value) === canary` let a numeric `1` match a foreign mint `"1"`. Tenant and persona compares were case-sensitive (`Tenant-A` ≠ `tenant-a`). An unbound mint (no `mintedInExchangeId`) was accepted. | The value must be a string equal to the canary, and the canary must pass `isValidBaselineObjectId`. Tenants and personas compare case-folded (`normStr`) and must be named (`isNamedTenant`). The mint must be bound to a host exchange that is not one of the twin arms. |
| Unlock decoy | `deniedBefore` accepted 401 (a stale or foreign credential), and the denied and granted arms only had to share method + path (two different GraphQL queries on `/graphql` passed). | The denied arm must fold to `forbidden` (403). The denied, probe, and granted arms must present the same credential fingerprint. The denied and granted arms must decode to the same `operationKey` and arguments. |

Reviewer bypass pins (`r305Pins`, each FP variant plus a confirming clean twin):
`r3-05-mass-assign-opus-multiplexed-op-alias-fp`, `r3-05-mass-assign-opus-foreign-ref-coercion-fp`,
`r3-05-mass-assign-opus-unlock-decoy-fp`. Each pin fails on the authored code (`e30982fa`).

Residuals (fail-closed, not FP):
- Production wiring does not yet pass `restrictedFieldPremises` or `hostMintLedger` into `verify_finding`, and the
  script-custody path (`script-nonauthz-custody.ts`) passes no premise sources. Live `mass_assignment` therefore
  rejects with `restricted_premise_missing` until an extractor feeds premises.
- Server Action probe arms built by `toProtocolArm` omit `requestHeaders`, so the kernel decodes them as REST
  (path-bound). The host binder still requires the action `opId` from the recorded fact.
