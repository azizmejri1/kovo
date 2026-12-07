# K3-STEPUP-ROTATION-REBIND: step-up bypass `secret_rotation` + `identity_rebind` effects (audit ID ledger)

- Date: 2026-12-07
- Scope: confirmation-kernel `kernel/oracles/protocol-state.ts` (`evaluateStepUpFactorBypass` / `stepUpPersisted`),
  host choreography `engine/tools/verify-finding-host-claim.ts` (`verifyStepUpClaim`), custody request type
  `verify/inline/non-authz-dispatch.ts` (`StepUpCustodyArms.effect`).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| K3-STEPUP-ROTATION-REBIND | `step_up_bypass` | The 5-arm step-up oracle could only prove `factor_removal` / `resource_deletion`, so step-up-gated secret regeneration (recovery codes, API secrets) and account identity changes (email / login handle) could never confirm. | Unchanged shared arms: wrong-factor control on the SAME decoded operation explicitly denied, anonymous control auth-denied, one principal on probe / control / readbacks, strict custody order, zero mutations inside the readback window, no sibling-route premise inference. New: `secret_rotation` = non-empty scalar leaf changed, returned by the probe response itself, never observed in any pre-probe response nor sent by the client (`rotation_not_fresh`); `identity_rebind` = after leaf is a string the probe carried (JSON body leaf or encoded path / query) that the before readback never held (`state_not_persisted`). |
| K3-STEPUP-ROTATION-REBIND-R1 | `step_up_bypass` (R3-05 review) | The after readback could carry the claimed value in its own request (query or JSON variables; REST read identity drops the query), so a reflected readback confirmed `identity_rebind` / `secret_rotation` with nothing persisted. | A value effect now rejects with `state_not_persisted` when the after readback's request carries the value. |
| K3-STEPUP-ROTATION-REBIND-R2 | `step_up_bypass` (R3-05 review) | A numeric `secret_rotation` leaf counted as probe-minted when it matched any leaf in the probe response, so a per-read counter matched an unrelated small int. | A number must equal the probe response's value at `statePath`. Strings keep the leaf-or-raw-substring binding. |

## Host derivation

`verifyStepUpClaim` derives the effect from host-read values (boolean flag -> `factor_removal`; gone -> `resource_deletion`;
changed scalar -> `identity_rebind` only when it equals the host-minted canary, else `secret_rotation`). For non-boolean
state the host pre-reads the current value; when the probe's JSON body carries that exact string, every arm carries a
fresh host canary there instead (keeps an `@` suffix), so an agent probe that already persisted its value cannot
self-confirm.

## Rejecting FP pins

`tests/parity/corpus/r305-k3-stepup-*.json` (`k3Pins`, replayed by `tests/kernel-stepup-rotation-rebind.test.ts`):
unchanged rotation leaf, rotation echoed before the probe, client-supplied rotation value, sibling-route wrong-factor
dominance, rebind value pre-existing in the before readback, rebind value not carried by the probe, after readback
reflecting the value from its own request, numeric rotation coincidence (`r305-k3-stepup-readback-reflection-fp`,
R3-05 review); each with a confirming clean twin.

## Follow-ups (outside the stream lease)

- `scripts/lib/golden-kernel-corpus.ts` has no `step_up_bypass` replay route (`GoldenOracle` excludes it) and
  `tests/v11-golden-kernel-corpus.test.ts` pins `step-up-recovery-code-regenerate-*` to `intra_tenant_rbac` / K3; the
  golden TP also lacks a same-operation wrong-factor control. Re-targeting those fixtures needs that route + test edit.
- `src/server/verify/leads/refuted-reject-codes.ts`: classify `rotation_not_fresh` explicitly (runtime default is already
  `refuted`; the AST totality extractor skips array-valued reject tables).
- `tests/kernel-parity-pin.test.ts` `PINNED_FP_SIGNATURES`: register the four `r305-k3-stepup-*` cases (diagnostic only).
